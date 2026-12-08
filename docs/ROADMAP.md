# Roadmap

## Alpha

- [x] Create public fork and project scaffolding.
- [x] Add `search_logs` wrapper.
- [x] Add dataset allowlist policy.
- [x] Remove server-side natural-language query handling in favor of Claude
      Code structured MCP calls.
- [x] Add CI, CodeQL, Dependency Review, Dependabot, and Scorecard.
- [x] Add structured audit logging for every MCP tool invocation.
- [x] Add optional Cortex XSIAM HTTP Log Collector export for audit events.
- [x] Restrict `execute_xql_query` to security/admin roles.
- [x] Add Entra ID token validation for HTTP transport.
- [x] Add optional AI gateway identity-forwarding validation for Portkey,
      LiteLLM, and similar gateways.
- [x] Add tool-level policy for every MCP tool.
- [x] Add role-to-XSIAM-credential broker using pre-provisioned profiles.
- [x] Add compact agent guidance, allowed dataset discovery, and XQL-backed
      field discovery for log-search agents.
- [x] Add agent workflow tests for Claude Code/Codex-style structured log
      searches.
- [x] Add typed row and aggregate dataset queries for security and non-security
      XSIAM datasets.
- [x] Add bounded result projection, byte/cell caps, query timeouts, and an
      XSIAM-aligned four-query concurrency ceiling.
- [x] Add encrypted principal/group/policy-bound keyset continuation.
- [x] Add blind Codex planning evaluation and opt-in live XSIAM workflow tests.
- [x] Document enterprise deployment architecture and current upstream MCP
      limitations.
- [x] Add alpha release process documentation.
- [x] Add AI review configuration for Codex, Claude, CodeRabbit, and Copilot.
- [x] Add engagement modes (`incident_response`, `threat_hunt`, `operations`,
      `unset`) with `set_engagement` and an engagement log, mode-aware tool
      policy that only narrows access, and the mode and case id on every audit
      event and continuation cursor
      ([Engagement Modes](ENGAGEMENT_MODES.md)).
- [x] Add the XQL cost guard on every query path: cost estimates, approval and
      reserve refusals with alternatives, a per-principal approval cap, a
      `quota` block on every result, and a result cache
      ([Configuration](CONFIGURATION.md#xql-cost-guard)).
- [x] Add `validate_xql` and classified XQL errors with links to the vendor's
      documentation ([XQL Validation](XQL_VALIDATION.md)).
- [x] Add tier-1 learned tenant facts, written by a separate learner process
      with evidence, expiry, verification, and administrator revert, and the
      tier-2 replay foundation ([Learning](LEARNING.md)).
- [x] Add the authored dataset catalogue, `find_datasets`, and the operator
      overlay `DATASET_CATALOGUE_OVERLAY_PATH`
      ([Dataset Catalogue](DATASET_CATALOGUE.md)).
- [x] Add question-shaped investigation helpers (`resolve_entity`,
      `entity_activity`, `firewall_traffic`, `firewall_verdict`,
      `dataset_health`, `threat_intel_lookup`, `coverage_gap`) that apply
      dataset policy, the cost guard, and a per-call query budget
      ([Investigation Helpers](INVESTIGATION_HELPERS.md)).
- [x] Add secrets guidance for workstations and servers, so the XSIAM API key
      stays out of `.env` ([Secrets And API Keys](SECRETS.md)).
- [x] Add gated endpoint script execution (`list_endpoint_scripts`,
      `run_endpoint_script`, `get_endpoint_script_run`): off unless
      `SCRIPT_RUN_ENABLED` is set, limited to listed scripts and groups, with
      an approval step before every run
      ([Configuration](CONFIGURATION.md#endpoint-script-execution),
      [Security Model](SECURITY_MODEL.md#endpoint-script-execution)).
- [ ] Validate Entra, gateway, dataset policy, tool policy, credential broker,
      and audit export against a non-production XSIAM tenant.
- [x] Complete FastMCP 3 compatibility work to remove the unpatched transitive
      `diskcache` dependency carried by FastMCP 2.x
      ([#26](https://github.com/ciaran-finnegan/cortex-xsiam-mcp-gateway/issues/26)).

## Beta

- [x] Add field-level output redaction
      ([Configuration](CONFIGURATION.md#output-redaction),
      [Security Model](SECURITY_MODEL.md#output-redaction)).
- [x] Add curated dataset catalogue configuration for production tenants: a
      built-in catalogue plus an operator overlay, validated at startup.
- [x] Cache the tenant dataset list for `list_log_datasets`, `find_datasets`,
      `validate_xql` and the investigation helpers: one short-lived cache per
      process, keyed by tenant, credential profile and key fingerprint
      (`DATASET_LIST_CACHE_TTL_SECONDS`).
- [ ] Add streaming XQL result retrieval.
- [x] Add policy tests for common enterprise roles: an example policy for six
      roles in `docs/examples/` and a table-driven suite that loads it.
- [x] Add deployment examples for container platforms: Docker Compose,
      Kubernetes and AWS ECS on Fargate, untested examples to adapt
      ([Deployment Examples](DEPLOYMENT_EXAMPLES.md)).
- [ ] Add XSIAM parser/dashboard content for MCP audit events.
- [ ] Add distributed query rate limiting and gateway replay/cursor state for
      horizontally scaled deployments.

## Stable

- [ ] Publish signed releases.
- [x] Add semantic versioning guidance.
- [x] Add upgrade/migration documentation ([Upgrading](UPGRADING.md)).
- [x] Add reference architectures for direct Entra deployments and optional
      Portkey/LiteLLM gateway deployments, and a static API key test group
      ([Reference Architectures](REFERENCE_ARCHITECTURES.md)).
- [x] Add security review checklist
      ([Security Review Checklist](SECURITY_REVIEW_CHECKLIST.md)).
