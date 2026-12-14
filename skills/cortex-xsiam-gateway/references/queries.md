# Queries

The gateway compiles XQL from a typed plan, checks it against dataset policy, redaction and the cost guard, and runs it. You never write XQL for a normal question. Limits are in `references/limits.md`; the reply in front of you is the authority.

## The typed plan (`query_dataset`)

| Argument | What it takes |
|---|---|
| `dataset` | One dataset you may query, as `find_datasets` or `list_log_datasets` gave it |
| `mode` | `rows` for examples, `aggregate` for counts, summaries, top values and trends |
| `fields` | Discovered fields to return; required for `rows`, left out for `aggregate` |
| `filters` | A list of `{field, operator, value, value_type}`; joined by `filter_logic` (`and` or `or`) |
| `metrics` | A list of `{function, alias, field}`; `function` is `count`, `count_distinct`, `sum`, `avg`, `min` or `max`; only `count` may leave out `field` |
| `group_by` | Discovered fields to group metrics by |
| `time_bucket` | `{field, size, unit}` to bin time for a trend; `unit` is `m`, `h` or `d` |
| `order_by` | At most two `{field, direction}` sorts; for paging, the last must be a stable tie-breaker |
| `timeframe` | Required: `{relative_ms}` or `{from_ms, to_ms}` in epoch milliseconds (the XSIAM shapes `relativeTime`, `from` and `to` are accepted too) |
| `limit` | Rows or groups; start at 25 or less |
| `enable_continuation` | Ask for a cursor on a row query; freezes a relative timeframe |
| `dry_run` | Return the XQL and its `cost_estimate` without running it |
| `approval` | Only after a cost guard refusal, and only the analyst's own words (see `SKILL.md`) |

Filter operators: `eq`, `neq`, `contains`, `not_contains`, `regex`, `not_regex`, `gt`, `gte`, `lt`, `lte`, `in`, `not_in`, `is_null`, `is_not_null`. `in` and `not_in` take a list; `is_null` and `is_not_null` take no value.

`value_type` is `literal` (the default), `timestamp_ms` for an epoch-millisecond value on a timestamp field (comparison operators only), or `enum` for an enum field, with the bare upper-case member name (`eq`, `neq`, `in` and `not_in` only). `get_learned_facts` with `kind` `enum_fields` lists fields that need `contains` instead of equality.

An example, counting endpoint events by type over the last hour:

```json
{
  "dataset": "xdr_data",
  "mode": "aggregate",
  "metrics": [{"function": "count", "alias": "events"}],
  "group_by": ["event_type"],
  "timeframe": {"relative_ms": 3600000},
  "limit": 10
}
```

`search_logs` is an older, simpler row search over one dataset. Prefer `query_dataset`.

## Reading a result

| Field | What it lets you say |
|---|---|
| `incomplete_result_warning` | Present when the result is, or may be, cut. It comes first. Never conclude absence from such a result |
| `has_more` | More rows or groups exist, or may exist |
| `has_more_certain` | With `has_more`: true when more certainly exist, false when the result only reached its limit |
| `total_matches` | `{value, relation}`: `eq` is an exact count, `gte` a lower bound |
| `truncation` | What the response budget cut: `cell_truncations`, `field_truncations` and `response_budget_exhausted` |
| `continuation` | `available`, and either a `cursor` with `expires_in_seconds` or a `reason` there is none |
| `provenance` | `query_id`, `query_sha256`, the `timeframe` used, and `content_trust` |
| `quota` | This gateway's estimate and the units spent; `cached` true when an identical query was served from the cache |
| `redaction` | Present when a redaction rule applies to you on the dataset: the `fields` hidden and `values_redacted` |

An identical query and timeframe repeated within the cache lifetime is served from a cache and spends nothing; `cost_guard` then says how old the result is. Change the query or the timeframe to run it again.

## Paging

- Paging needs `mode` `rows`, `enable_continuation` true, an `order_by` whose last field is a stable tie-breaker, and a timeframe.
- Pass only the `cursor`, exactly as returned, to `continue_dataset_query`. It works only for you, in the same mode and case, until it expires.
- When `continuation.reason` is `aggregate_raise_limit_or_narrow`, an aggregate was cut: raise the limit or narrow the query instead.
- Fetch one more page only when the user needs it. Never walk every page; aggregate instead.

## Raw XQL

- `validate_xql` checks a query without running it: comments are stripped, a terminal `| limit N` is required, the dataset must exist and be allowed, field names are checked against discovered fields, `=` on an enum field and `contains` on an IP address literal are flagged, and the timeframe must be present and within the maximum. It returns `ok`, `problems` (each with `code`, `severity`, `message`, `field`, `suggestion` and `docs`), a `corrected_query` built only from fixed rewrites, and a cost estimate. The query itself runs only with `probe`, over a short window, and only for a caller who may run raw XQL. The field check may run a small discovery sample, at most once an hour per dataset and under the cost guard, so it can spend a little quota.
- `execute_xql_query` runs raw XQL only for a privileged group whose dataset grant covers all datasets, never in `operations` or `unset`, only with a `timeframe`, and only when the query ends in `| limit N`. The limit is capped by the gateway. It is refused when a redaction rule applies to you on a dataset the query reads, or when a rule applies to you and the gateway cannot name every dataset the query reads.
- The cost guard checks raw XQL like any other query.
- XSIAM's own error text is never returned to you; see `references/errors.md` for the classes you get instead.
- When a typed plan can express the question, use `query_dataset`, even if the user asked for XQL.
