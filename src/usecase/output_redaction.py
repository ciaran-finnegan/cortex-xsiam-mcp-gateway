"""Field-level output redaction: ``OUTPUT_REDACTION_POLICY``.

An operator names fields, per dataset, whose values some groups must not see. The policy is a
JSON list of rules::

    [{"datasets": ["acme_hr_*"], "fields": ["salary", "home_*"], "exempt_groups": ["HR"]}]

A field in a matching dataset is redacted for a principal unless one of the principal's groups
is in that rule's ``exempt_groups``. Dataset and field names match case-insensitively, with
``*`` and ``?`` globs. When any rule applies to a principal on a dataset, the raw-record fields
(``_raw_log``, ``raw_log``, ``_raw_json`` and similar) are redacted there too, because they carry
every other field's value. An empty or unset policy redacts nothing and changes no output.

How it is enforced, so that it cannot be walked around through the gateway:

- Typed plans (``query_dataset``, ``continue_dataset_query``, ``search_logs`` and every helper
  built on ``run_plan``): a redacted field may not appear in a filter, sort, group-by, metric,
  metric alias, time bucket or seek key, because each of those reveals values or acts as an
  oracle. Such a plan is refused before it runs. A projected redacted field is replaced by
  ``REDACTION_MARKER`` in the rows XSIAM returns, before the response budget is applied, so
  neither the value nor its length reaches the caller.
- Raw XQL (``execute_xql_query`` and the ``validate_xql`` probe) can rename, aggregate,
  serialise or join a field, so name-based redaction cannot protect it. A principal subject to
  any rule on a dataset the query reads is refused. A query whose datasets cannot all be named
  (no dataset clause, ``preset``, ``datamodel``, ``call``, ``cold_dataset``, or a dataset clause
  that is not a plain name) is refused for a principal subject to any rule at all.
- Server-built queries that read several datasets (``run_generated_xql``, used by
  ``coverage_gap``) return derived columns that cannot be traced to one field, so they are
  refused when any rule applies to the caller on any dataset they read.
- Tools that return records from the case, issue and alert APIs rather than from a dataset,
  including the response actions that read a case or alert to preview a change, are refused
  when any rule applies to the caller on the datasets those records mirror (see
  ``API_RECORD_SOURCES``). Every tool is classified in ``TOOL_REDACTION_CLASSES``; a tool that is
  not is refused for a principal subject to any rule.

The gateway fails closed: a policy that cannot be parsed at request time refuses every
row-returning call. Start-up refuses a malformed policy (``validate_output_redaction_policy``).

No tool reads or changes the policy. Audit events record, per call, the datasets redacted, the
number of fields and values redacted and every refusal's rule, through a per-call holder that tool
output cannot write to.
"""

from __future__ import annotations

import fnmatch
import json
import re
from contextvars import ContextVar
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any

from config.config import get_config
from entities.MCPContext import MCPContext
from usecase.log_policy import DatasetAuthorizationError
from usecase.xql_builder import SAFE_IDENTIFIER_RE, strip_xql_comments

REDACTION_MARKER = "[REDACTED]"
POLICY_SETTING = "OUTPUT_REDACTION_POLICY"

# Fields that hold a whole record. Redacted wherever any rule applies to the caller on the dataset.
RAW_RECORD_FIELDS: tuple[str, ...] = ("_raw_log", "raw_log", "_raw_json", "raw_json", "_raw")

# How each tool's output is treated for a principal subject to any rule. Every tool the gateway can
# register is listed, with every feature switched on (tests/test_output_redaction.py checks this). A
# tool that is not listed, such as an operator's custom or remote component, is refused for a
# principal subject to any rule: nobody has said whether it returns redacted values.
TOOL_TYPED = "typed"  # redaction is enforced inside the tool
TOOL_NO_RECORDS = "no_records"  # returns no dataset rows or tenant API records
TOOL_API_RECORDS = "api_records"  # returns API records that mirror datasets; refused under a matching rule
TOOL_UNCOVERED = "documented_uncovered"  # returns records redaction cannot cover; documented, gated by tool policy

TOOL_REDACTION_CLASSES: dict[str, str] = {
    # Typed plans, raw XQL gates and helpers built on run_plan.
    "query_dataset": TOOL_TYPED,
    "continue_dataset_query": TOOL_TYPED,
    "search_logs": TOOL_TYPED,
    "discover_log_fields": TOOL_TYPED,
    "execute_xql_query": TOOL_TYPED,
    "validate_xql": TOOL_TYPED,
    "entity_activity": TOOL_TYPED,
    "dataset_health": TOOL_TYPED,
    "resolve_entity": TOOL_TYPED,
    "firewall_traffic": TOOL_TYPED,
    "firewall_verdict": TOOL_TYPED,
    "threat_intel_lookup": TOOL_TYPED,
    "coverage_gap": TOOL_TYPED,
    # Guidance, catalogue, quota, engagement, learning and action status.
    "get_dataset_query_guidance": TOOL_NO_RECORDS,
    "get_log_search_guidance": TOOL_NO_RECORDS,
    "get_xql_help": TOOL_NO_RECORDS,
    "get_xql_query_quota": TOOL_NO_RECORDS,
    "list_log_datasets": TOOL_NO_RECORDS,
    "find_datasets": TOOL_NO_RECORDS,
    "set_engagement": TOOL_NO_RECORDS,
    "get_engagement": TOOL_NO_RECORDS,
    "record_fact": TOOL_NO_RECORDS,
    "get_engagement_log": TOOL_NO_RECORDS,
    "get_learned_facts": TOOL_NO_RECORDS,
    "learning_digest": TOOL_NO_RECORDS,
    "revert_learned": TOOL_NO_RECORDS,
    "list_endpoint_scripts": TOOL_NO_RECORDS,
    "get_endpoint_action_status": TOOL_NO_RECORDS,
    "get_tenant_info": TOOL_NO_RECORDS,
    # Case, issue and alert API records.
    "get_issues": TOOL_API_RECORDS,
    "get_cases": TOOL_API_RECORDS,
    "get_case_details": TOOL_API_RECORDS,
    "get_alert_playbook_run": TOOL_API_RECORDS,
    "update_case": TOOL_API_RECORDS,
    "update_alert": TOOL_API_RECORDS,
    "block_hash": TOOL_API_RECORDS,
    "allow_hash": TOOL_API_RECORDS,
    # Endpoint, asset and script records that are not dataset rows. Documented as not covered;
    # control them with TOOL_ACCESS_POLICY and each feature's own groups.
    "run_endpoint_script": TOOL_UNCOVERED,
    "get_endpoint_script_run": TOOL_UNCOVERED,
    "retrieve_endpoint_files": TOOL_UNCOVERED,
    "isolate_endpoint": TOOL_UNCOVERED,
    "unisolate_endpoint": TOOL_UNCOVERED,
    "quarantine_file": TOOL_UNCOVERED,
    "restore_file": TOOL_UNCOVERED,
    "scan_endpoint": TOOL_UNCOVERED,
    "get_filtered_endpoints": TOOL_UNCOVERED,
    "get_assets": TOOL_UNCOVERED,
    "get_asset_by_id": TOOL_UNCOVERED,
    "get_assessment_profile_results": TOOL_UNCOVERED,
    "get_vulnerabilities": TOOL_UNCOVERED,
}

# Case records carry alert-derived text (descriptions name hosts and users), so a rule on any of
# these datasets refuses a tool that returns case records.
_CASE_RECORD_DATASETS: tuple[str, ...] = ("cases", "incidents", "alerts", "issues")
_ALERT_RECORD_DATASETS: tuple[str, ...] = ("alerts", "issues")

# The datasets each api_records tool's records mirror. A rule that applies to the caller on any
# of them refuses the tool before it runs, so nothing is read from XSIAM, not even a preview.
API_RECORD_SOURCES: dict[str, tuple[str, ...]] = {
    "get_issues": _ALERT_RECORD_DATASETS,
    "get_cases": _CASE_RECORD_DATASETS,
    "get_case_details": _CASE_RECORD_DATASETS,
    "get_alert_playbook_run": _ALERT_RECORD_DATASETS,
    # Both read the record they change and show it in the approval preview.
    "update_case": _CASE_RECORD_DATASETS,
    "update_alert": _ALERT_RECORD_DATASETS,
}

# Tools that read case records only when called with this argument: block_hash and allow_hash
# show the case's file artifacts (file names and verdicts) for a given case_id.
API_RECORD_ARGUMENT_SOURCES: dict[str, tuple[str, tuple[str, ...]]] = {
    "block_hash": ("case_id", _CASE_RECORD_DATASETS),
    "allow_hash": ("case_id", _CASE_RECORD_DATASETS),
}

# Refusal rules. Only these labels reach the audit event.
REFUSAL_RULES = frozenset(
    {
        "filter",
        "sort",
        "group_by",
        "metric",
        "metric_alias",
        "time_bucket",
        "raw_xql",
        "raw_xql_unresolved_dataset",
        "generated_query",
        "api_records",
        "unclassified_tool",
        "policy_invalid",
    }
)

_RULE_KEYS = frozenset({"datasets", "fields", "exempt_groups"})
_PATTERN_RE = re.compile(r"^[A-Za-z0-9_.*?-]{1,255}\Z")
_MAX_RULES = 200
_MAX_AUDITED_DATASETS = 32
_MAX_AUDITED_REFUSALS = 20
_REASON_TEXT = {
    "filter": "a filter",
    "sort": "a sort or continuation key",
    "group_by": "a group-by",
    "metric": "an aggregate metric",
    "metric_alias": "a metric alias",
    "time_bucket": "a time bucket",
}


class OutputRedactionPolicyError(ValueError):
    """OUTPUT_REDACTION_POLICY is not a valid list of rules."""


class RedactionRefusal(DatasetAuthorizationError):
    """A call was refused because it would reveal, or test, a field redacted for the caller.

    A subclass of ``DatasetAuthorizationError``, so every path that already refuses a dataset the
    caller may not query refuses this too, including helpers that re-raise from ``asyncio.gather``.
    """

    def __init__(self, rule: str, message: str, *, dataset: str | None = None, field_name: str | None = None):
        super().__init__(message)
        self.rule = rule if rule in REFUSAL_RULES else "policy_invalid"
        self.message = message
        self.dataset = _safe_name(dataset) if dataset else None
        self.field_name = _safe_name(field_name) if field_name else None

    @property
    def payload(self) -> dict[str, Any]:
        response: dict[str, Any] = {
            "success": False,
            "executed": False,
            "error": "output_redaction",
            "rule": self.rule,
            "message": self.message,
        }
        if self.dataset:
            response["dataset"] = self.dataset
        if self.field_name:
            response["field"] = self.field_name
        return response


@dataclass(frozen=True)
class RedactionRule:
    datasets: tuple[str, ...]
    fields: tuple[str, ...]
    exempt_groups: frozenset[str]

    def matches_dataset(self, dataset: str) -> bool:
        lowered = dataset.lower()
        return any(fnmatch.fnmatchcase(lowered, pattern) for pattern in self.datasets)

    def applies_to(self, principal: MCPContext) -> bool:
        return not (set(principal.groups or ()) & self.exempt_groups)


@dataclass(frozen=True)
class DatasetRedaction:
    """The fields redacted for one principal on one dataset. Patterns are lower case."""

    dataset: str
    patterns: tuple[str, ...]

    def is_redacted(self, name: str) -> bool:
        """True when ``name`` is a redacted field, a dotted sub-field of one, or an object holding one.

        Matching ignores case. The string-cast fields the typed builder converts keep their name, so
        they are matched here too.
        """
        if not isinstance(name, str) or not name:
            return False
        lowered = name.lower()
        parts = lowered.split(".")
        prefixes = [".".join(parts[: index + 1]) for index in range(len(parts))]
        for pattern in self.patterns:
            if any(fnmatch.fnmatchcase(prefix, pattern) for prefix in prefixes):
                return True
            pattern_parts = pattern.split(".")
            # A column such as "user" holds a redacted sub-field such as "user.email".
            for depth in range(1, len(pattern_parts)):
                if fnmatch.fnmatchcase(lowered, ".".join(pattern_parts[:depth])):
                    return True
        return False


@dataclass
class RedactionStats:
    fields: set[str] = field(default_factory=set)
    values: int = 0


# --- Policy ---


def parse_output_redaction_policy(raw: str | None) -> tuple[RedactionRule, ...]:
    """Parse and validate the policy. Unknown keys, empty lists and invalid names are refused."""
    if raw is None or not raw.strip():
        return ()
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as e:
        raise OutputRedactionPolicyError(f"Invalid {POLICY_SETTING} JSON: {e.msg}") from e
    if not isinstance(parsed, list):
        raise OutputRedactionPolicyError(f"{POLICY_SETTING} must be a JSON list of rules")
    if len(parsed) > _MAX_RULES:
        raise OutputRedactionPolicyError(f"{POLICY_SETTING} has more than {_MAX_RULES} rules")
    rules = []
    for index, item in enumerate(parsed):
        if not isinstance(item, dict):
            raise OutputRedactionPolicyError(f"{POLICY_SETTING} rule {index} must be an object")
        unknown = set(item) - _RULE_KEYS
        if unknown:
            raise OutputRedactionPolicyError(
                f"{POLICY_SETTING} rule {index} has unknown keys: {', '.join(sorted(map(str, unknown)))}"
            )
        datasets = _patterns(item.get("datasets"), index, "datasets")
        fields = _patterns(item.get("fields"), index, "fields")
        groups = item.get("exempt_groups", [])
        if not isinstance(groups, list) or not all(isinstance(group, str) and group.strip() for group in groups):
            raise OutputRedactionPolicyError(f"{POLICY_SETTING} rule {index} exempt_groups must be a list of group names")
        rules.append(
            RedactionRule(datasets=datasets, fields=fields, exempt_groups=frozenset(group.strip() for group in groups))
        )
    return tuple(rules)


def _patterns(value: Any, index: int, key: str) -> tuple[str, ...]:
    if not isinstance(value, list) or not value:
        raise OutputRedactionPolicyError(f"{POLICY_SETTING} rule {index} needs a non-empty {key} list")
    patterns = []
    for item in value:
        if not isinstance(item, str) or not _PATTERN_RE.match(item.strip()):
            raise OutputRedactionPolicyError(
                f"{POLICY_SETTING} rule {index} {key} entries must be names or * and ? globs"
            )
        pattern = item.strip().lower()
        if key == "fields" and any(char in segment for segment in pattern.split(".")[:-1] for char in "*?"):
            # "*.email" would also match every parent column ("*"), redacting the whole dataset.
            raise OutputRedactionPolicyError(
                f"{POLICY_SETTING} rule {index} fields entry {pattern!r} has a glob before its last dot; "
                "name the parent column literally, for example user.*"
            )
        patterns.append(pattern)
    return tuple(dict.fromkeys(patterns))


@lru_cache(maxsize=4)
def _parse_cached(raw: str) -> tuple[RedactionRule, ...]:
    # Keyed by the raw text, so a changed setting is parsed again. A malformed value is never cached.
    return parse_output_redaction_policy(raw)


def get_output_redaction_policy() -> tuple[RedactionRule, ...]:
    """Return the parsed policy, cached by its raw text. Raises OutputRedactionPolicyError."""
    return _parse_cached(get_config().output_redaction_policy or "")


def validate_output_redaction_policy() -> int:
    """Validate the policy at start-up and return its rule count. Raises on a malformed policy."""
    return len(get_output_redaction_policy())


def _rules_or_refuse(dataset: str | None) -> tuple[RedactionRule, ...]:
    try:
        return get_output_redaction_policy()
    except OutputRedactionPolicyError:
        # The policy cannot be evaluated, so nobody can be shown to be exempt.
        _refuse(
            "policy_invalid",
            "Output redaction policy is invalid, so row data is not allowed to be returned; contact the gateway operator.",
            dataset=dataset,
        )


def _applicable_rules(principal: MCPContext, dataset: str | None = None) -> list[RedactionRule]:
    rules = _rules_or_refuse(dataset)
    return [
        rule for rule in rules if rule.applies_to(principal) and (dataset is None or rule.matches_dataset(dataset))
    ]


def subject_to_any_rule(principal: MCPContext) -> bool:
    return bool(_applicable_rules(principal))


def dataset_redaction(principal: MCPContext, dataset: str) -> DatasetRedaction | None:
    """The redaction that applies to ``principal`` on ``dataset``, or None when nothing is redacted."""
    rules = _applicable_rules(principal, dataset)
    if not rules:
        return None
    patterns: list[str] = []
    for rule in rules:
        patterns.extend(rule.fields)
    patterns.extend(RAW_RECORD_FIELDS)
    return DatasetRedaction(dataset=dataset, patterns=tuple(dict.fromkeys(patterns)))


# --- Typed plans and rows ---


def enforce_plan(principal: MCPContext, plan: Any) -> DatasetRedaction | None:
    """Refuse a typed plan that filters, sorts, groups, measures or seeks on a redacted field.

    Returns the dataset's redaction (to apply to projected rows) or None.
    """
    redaction = dataset_redaction(principal, plan.dataset)
    if redaction is None:
        return None
    checks: list[tuple[str | None, str]] = []
    checks += [(item.field, "filter") for item in plan.filters]
    checks += [(item.field, "sort") for item in plan.order_by]
    checks += [(name, "group_by") for name in plan.group_by]
    checks += [(metric.field, "metric") for metric in plan.metrics]
    checks += [(metric.alias, "metric_alias") for metric in plan.metrics]
    if plan.time_bucket is not None:
        checks.append((plan.time_bucket.field, "time_bucket"))
    for name, rule in checks:
        if name and redaction.is_redacted(name):
            _refuse_field(rule, redaction.dataset, name)
    return redaction


def enforce_filter_fields(principal: MCPContext, dataset: str, filter_fields: list[Any]) -> DatasetRedaction | None:
    """The ``search_logs`` form of ``enforce_plan``: only filters are expressible there."""
    redaction = dataset_redaction(principal, dataset)
    if redaction is None:
        return None
    for name in filter_fields:
        if isinstance(name, str) and redaction.is_redacted(name):
            _refuse_field("filter", redaction.dataset, name)
    return redaction


def _refuse_field(rule: str, dataset: str, name: str) -> None:
    shown = _safe_name(name)
    _refuse(
        rule,
        f"Field {shown} is redacted for the caller on dataset {_safe_name(dataset)}, so it is not allowed in "
        f"{_REASON_TEXT[rule]}: that would reveal or test its values. Remove it, or ask an operator for an exempt group.",
        dataset=dataset,
        field_name=name,
    )


def redact_rows(rows: list[dict[str, Any]], redaction: DatasetRedaction | None) -> list[dict[str, Any]]:
    """Replace every redacted cell, null included, with the marker. Returns new row dicts."""
    if redaction is None:
        return rows
    decisions: dict[str, bool] = {}
    output = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        redacted_row = {}
        for key, value in row.items():
            if key not in decisions:
                decisions[key] = redaction.is_redacted(key)
            redacted_row[key] = REDACTION_MARKER if decisions[key] else value
        output.append(redacted_row)
    return output


def output_stats(rows: list[dict[str, Any]], redaction: DatasetRedaction | None) -> RedactionStats:
    """Count the redacted fields and cells in rows about to be returned, and record them for audit."""
    stats = RedactionStats()
    if redaction is None:
        return stats
    for row in rows:
        for key, value in row.items():
            if value == REDACTION_MARKER and redaction.is_redacted(key):
                stats.fields.add(key)
                stats.values += 1
    _record_redaction(redaction.dataset, stats)
    return stats


def response_block(redaction: DatasetRedaction | None, stats: RedactionStats) -> dict[str, Any]:
    """The additive ``redaction`` block of a typed query response. Empty when nothing applies."""
    if redaction is None:
        return {}
    return {
        "redaction": {
            "applied": stats.values > 0,
            "dataset": redaction.dataset,
            "fields": sorted(stats.fields),
            "values_redacted": stats.values,
            "marker": REDACTION_MARKER,
            "note": "Fields listed here are redacted for you by gateway policy; they cannot be filtered, sorted, grouped or measured.",
        }
    }


def redact_field_catalog(fields: list[dict[str, Any]], redaction: DatasetRedaction | None) -> list[dict[str, Any]]:
    """Mark redacted fields in a discovered field catalogue and hide their observed types.

    Names stay visible. Types are hidden because a sample's ``null`` type tells whether a value is set.
    """
    if redaction is None:
        return fields
    output = []
    for item in fields:
        name = item.get("name")
        if isinstance(name, str) and redaction.is_redacted(name):
            masked = {key: value for key, value in item.items() if key not in ("type", "observed_types")}
            output.append({**masked, "type": "redacted", "redacted": True})
        else:
            output.append(item)
    return output


# --- Raw XQL, generated queries and API records ---

_DATASET_WORD_RE = re.compile(r"(?<![\w.])dataset\b", re.IGNORECASE)
_DATASET_EQ_TAIL_RE = re.compile(r"\s*=\s*[A-Za-z_][A-Za-z0-9_]*(?![\w.*`?\-])")
_DATASET_IN_TAIL_RE = re.compile(r"\s+in\s*\(([^)]*)\)", re.IGNORECASE)
_UNION_WORD_RE = re.compile(r"(?<![\w.])union\b", re.IGNORECASE)
_UNION_TAIL_RE = re.compile(r"\s*(\(|[A-Za-z_][A-Za-z0-9_]*(?![\w.*`?\-]))")
_OPAQUE_SOURCE_RE = re.compile(r"(?<![\w.])(preset|datamodel|call|cold_dataset)\b", re.IGNORECASE)
_PLAIN_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\Z")
_FIRST_WORD_RE = re.compile(r"\s*([A-Za-z_]+)")
# Words that open an XQL stage. A parenthesised group that starts with one is a pipeline, not a
# value list or a function call.
_STAGE_WORDS = frozenset(
    {
        "alter", "arrayexpand", "bin", "call", "comp", "config", "dedup", "fields", "filter", "getrole", "iploc",
        "join", "limit", "replacenull", "search", "sort", "tag", "target", "top", "transaction", "union", "view",
        "windowcomp",
    }
)  # fmt: skip
_UNION_GROUP_RE = re.compile(r"(?<![\w.])union\s*\(", re.IGNORECASE)
_JOIN_GROUP_RE = re.compile(r"(?<![\w.])join\b[^|()]*\([^|]*?\)\s*as\b", re.IGNORECASE)


def raw_query_datasets(query: str) -> tuple[tuple[str, ...], bool]:
    """Return the datasets a raw query reads and whether that list is known to be complete.

    Reuses the cost guard's string masking and dataset extraction, then checks every ``dataset``
    and ``union`` keyword was read as a plain name and every pipeline starts from a dataset
    clause of its own. Anything else (a preset, a data model, a saved-query call, cold storage,
    a quoted or glob name, or a pipeline with no dataset clause, which reads the tenant's
    default query target) is incomplete.
    """
    from usecase import cost_guard

    try:
        stripped = strip_xql_comments(query)
    except ValueError:
        return (), False
    masked = cost_guard._mask_strings(stripped)
    datasets = cost_guard._datasets(masked)
    complete = bool(datasets) and not _OPAQUE_SOURCE_RE.search(masked) and _every_pipeline_names_its_source(masked)
    for match in _DATASET_WORD_RE.finditer(masked):
        tail = masked[match.end() :]
        if _DATASET_EQ_TAIL_RE.match(tail):
            continue
        listed = _DATASET_IN_TAIL_RE.match(tail)
        if listed and all(_PLAIN_NAME_RE.match(item.strip()) for item in listed.group(1).split(",")):
            continue
        complete = False
    for match in _UNION_WORD_RE.finditer(masked):
        if not _UNION_TAIL_RE.match(masked[match.end() :]):
            complete = False
    return datasets, complete


def _every_pipeline_names_its_source(masked: str) -> bool:
    """True when the top-level pipeline and every subquery start from an explicit ``dataset`` clause.

    A pipeline with no dataset clause reads the tenant's default query target, so naming a
    dataset somewhere else in the query (a later ``union``, a join's other side) says nothing
    about what that pipeline reads. The cost guard's split returns each subquery that names a
    dataset, then the top level, each with those subqueries blanked out; a parenthesised group
    still left in one of them is a value list, a function call, or a pipeline with no source.
    """
    from usecase import cost_guard

    for pipeline in cost_guard._pipelines(masked):
        stages = [stage for stage in _split_stages(pipeline) if _first_word(stage) != "config"]
        if not stages or _first_word(stages[0]) != "dataset":
            return False
        if _UNION_GROUP_RE.search(pipeline) or _JOIN_GROUP_RE.search(pipeline):
            return False
        if any("|" in group or _first_word(group) in _STAGE_WORDS for group in _groups(pipeline)):
            return False
    return True


def _first_word(text: str) -> str:
    match = _FIRST_WORD_RE.match(text)
    return match.group(1).lower() if match else ""


def _split_stages(pipeline: str) -> list[str]:
    """Split a masked pipeline on the pipes outside parentheses."""
    stages, depth, start = [], 0, 0
    for position, char in enumerate(pipeline):
        if char == "(":
            depth += 1
        elif char == ")":
            depth = max(depth - 1, 0)
        elif char == "|" and depth == 0:
            stages.append(pipeline[start:position])
            start = position + 1
    stages.append(pipeline[start:])
    return stages


def _groups(pipeline: str) -> list[str]:
    """The text inside every parenthesised group of a masked pipeline, at any depth."""
    groups, open_positions = [], []
    for position, char in enumerate(pipeline):
        if char == "(":
            open_positions.append(position)
        elif char == ")" and open_positions:
            groups.append(pipeline[open_positions.pop() + 1 : position])
    # An unclosed group still holds whatever follows it.
    groups.extend(pipeline[position + 1 :] for position in open_positions)
    return groups


def ensure_raw_xql_unredacted(principal: MCPContext, query: str) -> None:
    """Refuse raw XQL for a principal subject to a rule on any dataset the query reads."""
    if not _applicable_rules(principal):
        return
    datasets, complete = raw_query_datasets(query)
    if not complete:
        _refuse(
            "raw_xql_unresolved_dataset",
            "Raw XQL is not allowed for the caller: output redaction applies to the caller, and the gateway cannot "
            "name every dataset this query reads. Use query_dataset, which applies redaction.",
        )
    for dataset in datasets:
        if dataset_redaction(principal, dataset) is not None:
            _refuse(
                "raw_xql",
                f"Raw XQL is not allowed for the caller on dataset {_safe_name(dataset)}: fields there are redacted for "
                "the caller, and raw XQL can rename or aggregate them. Use query_dataset, which applies redaction.",
                dataset=dataset,
            )


def ensure_generated_query_unredacted(principal: MCPContext, datasets: tuple[str, ...]) -> None:
    """Refuse a server-built multi-dataset query whose output columns cannot be traced to fields."""
    for dataset in datasets:
        if dataset_redaction(principal, dataset) is not None:
            _refuse(
                "generated_query",
                f"This helper is not allowed for the caller on dataset {_safe_name(dataset)}: fields there are redacted "
                "for the caller, and this helper returns values derived from them. Use query_dataset instead.",
                dataset=dataset,
            )


def ensure_api_records_unredacted(
    principal: MCPContext, tool_name: str, arguments: dict[str, Any] | None = None
) -> None:
    """Refuse a tool whose output redaction cannot cover for this caller. Call after tool authorisation.

    An ``api_records`` tool is refused when a rule applies to the caller on the datasets its records
    mirror. A tool missing from ``TOOL_REDACTION_CLASSES`` is refused for a caller subject to any
    rule. Typed, no-records and documented-uncovered tools pass here.
    """
    tool_class = TOOL_REDACTION_CLASSES.get(tool_name)
    if tool_class is None:
        if subject_to_any_rule(principal):
            _refuse(
                "unclassified_tool",
                f"{_safe_tool_name(tool_name)} is not allowed for the caller: output redaction applies to the caller, "
                "and this tool has not been classified for redaction, so the gateway cannot tell whether it returns "
                "redacted values.",
            )
        return
    if tool_class != TOOL_API_RECORDS:
        return
    sources = API_RECORD_SOURCES.get(tool_name, ())
    conditional = API_RECORD_ARGUMENT_SOURCES.get(tool_name)
    if conditional is not None:
        argument, conditional_sources = conditional
        value = (arguments or {}).get(argument)
        if value is not None and value != "":
            sources = conditional_sources
    for dataset in sources:
        if dataset_redaction(principal, dataset) is not None:
            _refuse(
                "api_records",
                f"{tool_name} is not allowed for the caller: it returns {dataset} records whose fields are redacted for "
                "the caller, and the API records cannot be redacted field by field.",
                dataset=dataset,
            )


# --- Audit holder ---


@dataclass
class _CallState:
    """What one tool call's audit event records about redaction. Counts and names only, never values.

    One mutable holder per call, shared with ``asyncio.gather`` children, as in ``xql_errors``.
    """

    datasets: list[str] = field(default_factory=list)
    fields: set[tuple[str, str]] = field(default_factory=set)
    values: int = 0
    refusals: list[dict[str, str]] = field(default_factory=list)


_call_state: ContextVar[_CallState | None] = ContextVar("output_redaction_call_state", default=None)


def open_call_state():
    """Open a fresh holder for this tool call. Returns a token for ``reset_call_state``."""
    return _call_state.set(_CallState())


def reset_call_state(token) -> None:
    _call_state.reset(token)


def _state() -> _CallState:
    """This call's holder. Outside a tool call (the learner, a direct call) a throwaway one, so no
    holder is left in the context to collect counts and refusals from later, unrelated calls."""
    state = _call_state.get()
    return state if state is not None else _CallState()


def _record_redaction(dataset: str, stats: RedactionStats) -> None:
    state = _state()
    name = _safe_name(dataset)
    if name not in state.datasets and len(state.datasets) < _MAX_AUDITED_DATASETS:
        state.datasets.append(name)
    state.fields.update((name, field_name.lower()) for field_name in stats.fields)
    state.values += stats.values


def _refuse(rule: str, message: str, *, dataset: str | None = None, field_name: str | None = None):
    refusal = RedactionRefusal(rule, message, dataset=dataset, field_name=field_name)
    state = _state()
    if len(state.refusals) < _MAX_AUDITED_REFUSALS:
        entry = {"rule": refusal.rule}
        if refusal.dataset:
            entry["dataset"] = refusal.dataset
        state.refusals.append(entry)
    raise refusal


def current_audit_summary() -> dict[str, Any] | None:
    """The redaction part of this call's audit event, or None when redaction played no part."""
    state = _call_state.get()
    if state is None or not (state.datasets or state.refusals):
        return None
    summary: dict[str, Any] = {
        "applied": state.values > 0,
        "datasets": list(state.datasets),
        "fields_redacted": len(state.fields),
        "values_redacted": state.values,
    }
    if state.refusals:
        summary["refusals"] = [dict(item) for item in state.refusals]
    return summary


def _safe_name(value: Any) -> str:
    return value if isinstance(value, str) and SAFE_IDENTIFIER_RE.match(value) else "<invalid>"


def _safe_tool_name(value: Any) -> str:
    return value if isinstance(value, str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", value) else "This tool"
