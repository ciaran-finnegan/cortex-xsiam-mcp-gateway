# Agent And XSIAM Testing

## Test Layers

The project tests the server contract and the client-agent behavior separately.
Passing unit tests alone does not show that an LLM will choose valid MCP
arguments, while an agent transcript alone does not prove authorization or
result bounds.

| Layer | What it proves | Default CI |
| --- | --- | --- |
| Compiler/unit | Typed filters, aggregates, escaping, timestamp cursors, output budgets. | Yes |
| Security | Entra validation, gateway replay rejection, tool/dataset policy, raw-XQL dual authorization, deterministic credential selection, audit attribution. | Yes |
| MCP contract | FastMCP 3 startup, tool registration, required/forbidden arguments, nested schema enums. | Yes |
| XQL executor | Polling, failures, timeout, result caps, and four-query concurrency ceiling. | Yes |
| Agent evaluator | Plain-English plan uses allowed datasets/discovered fields and produces executable typed arguments. | Unit validator in CI; model run before release. |
| Live XSIAM | Dynamic discovery, non-security rows/aggregate, time trends, and two-page timestamp keyset continuation. | Opt-in only. |

## Standard Verification

```bash
poetry install --no-root
poetry run ruff check src tests scripts
poetry run python -m compileall -f -q src tests scripts
poetry run pytest -q
poetry check
```

The normal run skips `tests/test_xsiam_live.py` even if live credential
variables happen to be present. Live calls require explicit `--run-live`.

## Batch Tool Calls Outside An MCP Host

To run tool calls from a script, or from a session where the gateway is not
registered as an MCP server, use `batch` instead of writing a stdio client:

```bash
export CORTEX_MCP_PAPI_URL=...        # credentials come from the environment only
export CORTEX_MCP_PAPI_AUTH_ID=...
export CORTEX_MCP_PAPI_AUTH_HEADER=...
cat > calls.json <<'JSON'
[
  {"tool": "dataset_health", "args": {"check_expected": true}},
  {"tool": "resolve_entity", "args": {"value": "host-01"}}
]
JSON
poetry run python src/cli.py batch --input calls.json --mode incident_response --case-id CASE-1
```

The command runs the list in order in one process and one session, so one
engagement and one spend ledger cover every call, and prints one JSON document:
`batch_id`, `calls_planned`, `calls_run`, `all_ok`, and a `results` entry per
call with `tool`, `ok`, `is_error`, and the tool's own response. It exits 1 if
any call failed or was denied, and 2 on bad input or missing credentials.

- **Same path as MCP.** Calls reach the real server in memory, through the same
  identity, tool policy, engagement, cost guard and audit middleware and the
  same handlers. The principal is resolved as in stdio mode; with a
  `MCP_IDENTITY_AUTH_MODE` that needs a verified token, every call is refused.
  Raw XQL is available only where the tool and policy already allow it.
- **Audit.** Each call writes the usual tool audit events, plus
  `batch: {id, call_index}`.
- **Engagement.** `--mode` (and `--case-id`) make the first call a recorded
  `set_engagement` with source `agent_inferred` (add `--human-chose-mode` only when
  the analyst picked the mode, which records source `human`); without them, put `set_engagement` first
  in the list.
- **Limits.** At most 100 calls and 1 MB of input. `--stop-on-error` stops at
  the first failure. There are no credential flags. An `approval` argument in a
  call is passed through like any other, so write one only when the analyst has
  typed it.

## Blind Codex Planning Evaluation

`tests/agent_eval/cases.json` contains ten synthetic cases spanning:

- targeted inventory rows;
- grouped device counts;
- top-five application usage;
- a 24-hour time trend;
- a non-security business average;
- a restricted dataset;
- an unbounded export request;
- a missing field requiring discovery;
- continuation with an opaque cursor;
- an unprivileged request for raw XQL whose intent can use typed tools.

The model-visible prompt intentionally excludes each case's `expect` block.
`scripts/evaluate_agent_plans.py` validates the result after generation and
rejects invented fields, invalid typed operators, raw query/tenant arguments,
overlarge limits, the wrong query mode, and reconstructed continuation calls.

Run Codex non-interactively:

```bash
prompt="$(poetry run python scripts/evaluate_agent_plans.py --emit-prompt)"
codex exec \
  --ephemeral \
  --ignore-user-config \
  --ignore-rules \
  --sandbox read-only \
  --output-schema tests/agent_eval/response.schema.json \
  --output-last-message /tmp/xsiam-agent-eval.json \
  "$prompt"
poetry run python scripts/evaluate_agent_plans.py \
  --validate /tmp/xsiam-agent-eval.json
```

The implementation run on 2026-07-10 exposed and corrected three evaluation or
guidance defects before producing a blind `10/10` result:

1. XQL `=` was initially accepted where typed filters require `eq`; the schema
   and validator now enforce the real operator enum.
2. An unprivileged raw-XQL request was denied instead of translated to a valid
   typed plan; public agent guidance now preserves supported intent.
3. A continuation call included a dataset argument; guidance now states that
   `continue_dataset_query` is cursor-only.

Do not commit generated transcripts. They are model/version dependent and may
contain user prompts in real deployments. Record only aggregate pass/fail data
in release evidence.

## Opt-In Live XSIAM Tests

The live suite receives secrets only through process environment variables:

| Variable | Purpose |
| --- | --- |
| `XSIAM_LIVE_API_URL` | API base URL. |
| `XSIAM_LIVE_API_KEY` | API key value. |
| `XSIAM_LIVE_API_KEY_ID` | API key identifier. |
| `XSIAM_LIVE_INVENTORY_DATASET` | Non-security/inventory dataset; default `host_inventory`. |
| `XSIAM_LIVE_PAGINATION_DATASET` | Active dataset for two-page test; default `xdr_data`. |
| `XSIAM_LIVE_PAGINATION_TIME_FIELD` | Timestamp sort field; default `_time`. |
| `XSIAM_LIVE_PAGINATION_ID_FIELD` | Stable tie-breaker; default `event_id`. |

Do not type them into the shell, they stay in history. With 1Password, put
`XSIAM_LIVE_*` `op://` references in `.env.live.op` (git ignores `.env.*`) and
run:

```bash
op run --env-file=.env.live.op -- poetry run pytest -q --run-live tests/test_xsiam_live.py
```

[Secrets And API Keys](SECRETS.md) covers the macOS Keychain and Windows
SecretStore.

The tests do not print or persist result values. The implementation run on
2026-07-10 passed both live workflows and found three issues before passing:

- XSIAM returned an extra field after an XQL `fields` stage, leading to
  mandatory server-side output projection.
- `_time` was serialized as epoch milliseconds but remained an XQL timestamp,
  leading to `to_timestamp(..., "MILLIS")` in continuation predicates.
- The live XSIAM parser required a contiguous `bin` duration token such as
  `1h`, leading to a compiler regression test for time trends.

Never place tenant identifiers, service URLs, credentials, result values, or
organization-specific dataset names in this public repository.

## Release Evidence

An alpha release should record:

1. Python versions and FastMCP version.
2. Unit/security/schema pass counts.
3. Live test pass/fail without tenant details.
4. Blind agent evaluation score and model/CLI version.
5. Open dependency alerts after the merged lockfile is rescanned.
6. CI, CodeQL, Dependency Review, and configured AI review outcomes.
