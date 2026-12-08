from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

from pkg.util import REMOTE_DIR


class Settings(BaseSettings):
    """
    A simple, flat configuration model using Pydantic.
    It loads settings from environment variables.
    """

    # --- Server Settings ---
    mcp_transport: str = Field("stdio", validation_alias="MCP_TRANSPORT")
    mcp_host: str = Field("0.0.0.0", validation_alias="MCP_HOST")
    mcp_port: int = Field(8080, validation_alias="MCP_PORT")
    mcp_path: str = Field("/api/v1/stream/mcp", validation_alias="MCP_PATH")
    allow_unauthenticated_http: bool = Field(
        False,
        validation_alias="MCP_ALLOW_UNAUTHENTICATED_HTTP",
    )
    elicitation_enabled: bool = Field(False, validation_alias="MCP_ELICITATION_ENABLED")
    write_tools_enabled: bool = Field(False, validation_alias="MCP_WRITE_TOOLS_ENABLED")
    isolate_endpoint_tool_enabled: bool = Field(False, validation_alias="MCP_ISOLATE_ENDPOINT_TOOL_ENABLED")
    http_response_error_message_max_size: int = Field(1000, validation_alias="CORTEX_MCP_RESPONSE_ERROR_MAX_SIZE")

    # --- PAPI Settings ---
    papi_url_env_key: str = Field("", validation_alias="CORTEX_MCP_PAPI_URL")
    papi_auth_header_key: str = Field("", validation_alias="CORTEX_MCP_PAPI_AUTH_HEADER")
    papi_auth_id_key: str = Field("", validation_alias="CORTEX_MCP_PAPI_AUTH_ID")

    max_objects_to_retrieve: int = Field(50, validation_alias="MAX_OBJECTS_TO_RETRIEVE")

    # --- Log Settings ---
    log_enable_uvicorn_access_logs: bool = Field(True, validation_alias="LOG_ENABLE_UVICORN_ACCESS_LOGS")
    log_level: str = Field("INFO", validation_alias="LOG_LEVEL")

    # --- Log Search Authorization Settings ---
    log_search_default_principal_id: str = Field("service-account", validation_alias="LOG_SEARCH_DEFAULT_PRINCIPAL_ID")
    log_search_default_groups: str = Field("", validation_alias="LOG_SEARCH_DEFAULT_GROUPS")
    log_search_dataset_policy: str = Field(
        '{"Security": ["*"], "SOC": ["xdr_data"], "Tier1": ["xdr_data"], "learner": ["xql_query_center_history"]}',
        validation_alias="LOG_SEARCH_DATASET_POLICY",
    )
    raw_xql_privileged_groups: str = Field(
        "Security,Admin",
        validation_alias="RAW_XQL_PRIVILEGED_GROUPS",
    )
    # JSON list of {"datasets", "fields", "exempt_groups"} rules. Empty means no redaction.
    output_redaction_policy: str = Field("", validation_alias="OUTPUT_REDACTION_POLICY")
    tool_access_policy: str = Field(
        (
            '{"Admin":["*"],"Security":["*"],'
            '"SOC":["get_log_search_guidance","find_datasets","resolve_entity","firewall_traffic","firewall_verdict","entity_activity","dataset_health","threat_intel_lookup","coverage_gap","list_log_datasets","discover_log_fields","search_logs",'
            '"get_dataset_query_guidance","get_xql_help","query_dataset","continue_dataset_query",'
            '"get_xql_query_quota","get_cases","get_issues",'
            '"set_engagement","get_engagement","record_fact","get_engagement_log","get_learned_facts"],'
            '"Tier1":["get_log_search_guidance","find_datasets","resolve_entity","firewall_traffic","firewall_verdict","entity_activity","dataset_health","threat_intel_lookup","coverage_gap","list_log_datasets","discover_log_fields","search_logs",'
            '"get_dataset_query_guidance","get_xql_help","query_dataset","continue_dataset_query",'
            '"get_xql_query_quota","get_cases","get_issues",'
            '"set_engagement","get_engagement","record_fact","get_engagement_log","get_learned_facts"],'
            '"learner":["query_dataset","discover_log_fields"]}'
        ),
        validation_alias="TOOL_ACCESS_POLICY",
    )

    # --- Incoming Identity Settings ---
    identity_auth_mode: str = Field("none", validation_alias="MCP_IDENTITY_AUTH_MODE")
    entra_tenant_id: str = Field("", validation_alias="ENTRA_TENANT_ID")
    entra_issuer: str = Field("", validation_alias="ENTRA_ISSUER")
    entra_audience: str = Field("", validation_alias="ENTRA_AUDIENCE")
    entra_jwks_uri: str = Field("", validation_alias="ENTRA_JWKS_URI")
    entra_jwt_public_key: str = Field("", validation_alias="ENTRA_JWT_PUBLIC_KEY")
    entra_jwt_algorithm: str = Field("RS256", validation_alias="ENTRA_JWT_ALGORITHM")
    entra_required_scopes: str = Field("", validation_alias="ENTRA_REQUIRED_SCOPES")
    entra_principal_claims: str = Field(
        "preferred_username,upn,email,oid,sub",
        validation_alias="ENTRA_PRINCIPAL_CLAIMS",
    )
    entra_groups_claim: str = Field("groups", validation_alias="ENTRA_GROUPS_CLAIM")
    entra_roles_claim: str = Field("roles", validation_alias="ENTRA_ROLES_CLAIM")

    # --- Static Client API Keys (MCP_IDENTITY_AUTH_MODE=api_key) ---
    # JSON object of key id to {"sha256", "principal", "groups", optional "expires", "disabled"}.
    # Holds hashes only. Inject at start like the XSIAM API key, never commit it.
    api_keys: str = Field("", validation_alias="MCP_API_KEYS")

    # --- Optional Trusted AI Gateway Identity Settings ---
    gateway_shared_secret: str = Field("", validation_alias="MCP_GATEWAY_SHARED_SECRET")
    gateway_allowed_issuers: str = Field("", validation_alias="MCP_GATEWAY_ALLOWED_ISSUERS")
    gateway_max_clock_skew_seconds: int = Field(
        300,
        validation_alias="MCP_GATEWAY_MAX_CLOCK_SKEW_SECONDS",
    )
    gateway_nonce_cache_size: int = Field(
        10000,
        ge=1,
        validation_alias="MCP_GATEWAY_NONCE_CACHE_SIZE",
    )
    gateway_principal_header: str = Field(
        "X-MCP-Gateway-Principal",
        validation_alias="MCP_GATEWAY_PRINCIPAL_HEADER",
    )
    gateway_groups_header: str = Field(
        "X-MCP-Gateway-Groups",
        validation_alias="MCP_GATEWAY_GROUPS_HEADER",
    )
    gateway_roles_header: str = Field(
        "X-MCP-Gateway-Roles",
        validation_alias="MCP_GATEWAY_ROLES_HEADER",
    )
    gateway_issuer_header: str = Field(
        "X-MCP-Gateway-Issuer",
        validation_alias="MCP_GATEWAY_ISSUER_HEADER",
    )
    gateway_timestamp_header: str = Field(
        "X-MCP-Gateway-Timestamp",
        validation_alias="MCP_GATEWAY_TIMESTAMP_HEADER",
    )
    gateway_nonce_header: str = Field(
        "X-MCP-Gateway-Nonce",
        validation_alias="MCP_GATEWAY_NONCE_HEADER",
    )
    gateway_signature_header: str = Field(
        "X-MCP-Gateway-Signature",
        validation_alias="MCP_GATEWAY_SIGNATURE_HEADER",
    )

    # --- XSIAM Credential Broker Settings ---
    xsiam_credential_broker_enabled: bool = Field(
        False,
        validation_alias="XSIAM_CREDENTIAL_BROKER_ENABLED",
    )
    xsiam_credential_profiles: str = Field(
        "{}",
        validation_alias="XSIAM_CREDENTIAL_PROFILES",
    )

    # --- Dataset Catalogue Settings ---
    dataset_catalogue_overlay_path: str = Field("", validation_alias="DATASET_CATALOGUE_OVERLAY_PATH")
    # JSON object: engagement mode -> expected log sources, each a dataset name or "domain:<catalogue domain>".
    # Read by dataset_health(check_expected=true). Configuration only: no tool can change it.
    dataset_health_expected_sources: str = Field("{}", validation_alias="DATASET_HEALTH_EXPECTED_SOURCES")

    # --- Structured Dataset Query Settings ---
    dataset_query_max_rows: int = Field(
        100,
        ge=1,
        le=1000,
        validation_alias="DATASET_QUERY_MAX_ROWS",
    )
    dataset_query_max_fields: int = Field(25, validation_alias="DATASET_QUERY_MAX_FIELDS")
    dataset_query_max_filters: int = Field(20, validation_alias="DATASET_QUERY_MAX_FILTERS")
    dataset_query_max_metrics: int = Field(8, validation_alias="DATASET_QUERY_MAX_METRICS")
    dataset_query_max_group_fields: int = Field(5, validation_alias="DATASET_QUERY_MAX_GROUP_FIELDS")
    dataset_query_max_response_bytes: int = Field(
        65536,
        validation_alias="DATASET_QUERY_MAX_RESPONSE_BYTES",
    )
    dataset_query_max_cell_chars: int = Field(
        2048,
        validation_alias="DATASET_QUERY_MAX_CELL_CHARS",
    )
    dataset_query_max_timeframe_ms: int = Field(
        2592000000,
        validation_alias="DATASET_QUERY_MAX_TIMEFRAME_MS",
    )
    dataset_query_cursor_secret: str = Field(
        "",
        validation_alias="DATASET_QUERY_CURSOR_SECRET",
    )
    dataset_query_cursor_ttl_seconds: int = Field(
        900,
        validation_alias="DATASET_QUERY_CURSOR_TTL_SECONDS",
    )
    xql_max_concurrent_queries: int = Field(
        4,
        validation_alias="XQL_MAX_CONCURRENT_QUERIES",
    )
    xql_start_retry_attempts: int = Field(
        1,
        ge=0,
        le=2,
        validation_alias="XQL_START_RETRY_ATTEMPTS",
    )
    xql_start_retry_backoff_seconds: float = Field(
        2.0,
        ge=0,
        le=30,
        validation_alias="XQL_START_RETRY_BACKOFF_SECONDS",
    )
    xql_max_query_chars: int = Field(
        32768,
        validation_alias="XQL_MAX_QUERY_CHARS",
    )
    xql_enum_fields: str = Field("{}", validation_alias="XQL_ENUM_FIELDS")
    xql_timeout_ceiling_seconds: int = Field(
        120,
        ge=1,
        validation_alias="XQL_TIMEOUT_CEILING_SECONDS",
    )
    xql_timeout_approved_ceiling_seconds: int = Field(
        300,
        ge=1,
        validation_alias="XQL_TIMEOUT_APPROVED_CEILING_SECONDS",
    )

    # --- XQL Cost Guard Settings ---
    cost_guard_enabled: bool = Field(True, validation_alias="COST_GUARD_ENABLED")
    cost_guard_unit_bands: str = Field(
        '{"light":[0.001,0.5],"medium":[0.05,2.5],"heavy":[2,9],"extreme":[5,32]}',
        validation_alias="COST_GUARD_UNIT_BANDS",
    )
    cost_guard_dataset_tiers: str = Field(
        (
            '{"xdr_data":"heavy","xdr_*":"heavy","*_story":"heavy",'
            '"auth_logs":"heavy","amazon_aws_raw":"heavy","msft_azure_raw":"heavy","google_gcp_*":"heavy",'
            '"panw_ngfw_traffic_raw":"medium","panw_ngfw_url_raw":"medium","msft_azure_flowlogs_raw":"medium",'
            '"xql_query_center_history":"light"}'
        ),
        validation_alias="COST_GUARD_DATASET_TIERS",
    )
    cost_guard_default_tier: str = Field("medium", validation_alias="COST_GUARD_DEFAULT_TIER")
    cost_guard_selective_fields: str = Field(
        "agent_hostname,agent_id,endpoint_id,endpoint_name,host_name,hostname",
        validation_alias="COST_GUARD_SELECTIVE_FIELDS",
    )
    cost_guard_partition_fields: str = Field("event_type", validation_alias="COST_GUARD_PARTITION_FIELDS")
    cost_guard_host_fields: str = Field(
        '{"xdr_data":"agent_hostname"}',
        validation_alias="COST_GUARD_HOST_FIELDS",
    )
    cost_guard_cheaper_datasets: str = Field(
        '{"amazon_aws_raw":["cloud_audit_logs"],"msft_azure_raw":["cloud_audit_logs"]}',
        validation_alias="COST_GUARD_CHEAPER_DATASETS",
    )
    # Used only if the engagement mode policy cannot be read; they match the unset mode's operations row.
    cost_guard_approval_threshold_units: float = Field(
        1.0,
        ge=0,
        validation_alias="COST_GUARD_APPROVAL_THRESHOLD_UNITS",
    )
    cost_guard_reserve_units: float = Field(20.0, ge=0, validation_alias="COST_GUARD_RESERVE_UNITS")
    cost_guard_approval_daily_cap_units: float = Field(
        10.0,
        ge=0,
        validation_alias="COST_GUARD_APPROVAL_DAILY_CAP_UNITS",
    )
    cost_guard_daily_quota_units: float = Field(0.0, ge=0, validation_alias="COST_GUARD_DAILY_QUOTA_UNITS")
    cost_guard_quota_stale_seconds: int = Field(300, ge=0, validation_alias="COST_GUARD_QUOTA_STALE_SECONDS")
    cost_guard_low_quota_warning_units: float = Field(
        0.0,
        ge=0,
        validation_alias="COST_GUARD_LOW_QUOTA_WARNING_UNITS",
    )
    cost_guard_elicitation_enabled: bool = Field(True, validation_alias="COST_GUARD_ELICITATION_ENABLED")
    cost_guard_elicitation_timeout_seconds: int = Field(
        120,
        ge=1,
        validation_alias="COST_GUARD_ELICITATION_TIMEOUT_SECONDS",
    )
    cost_guard_long_slot_seconds: int = Field(60, ge=1, validation_alias="COST_GUARD_LONG_SLOT_SECONDS")
    cost_guard_long_slot_limit: int = Field(2, ge=1, validation_alias="COST_GUARD_LONG_SLOT_LIMIT")
    cost_guard_cache_ttl_seconds: int = Field(600, ge=0, validation_alias="COST_GUARD_CACHE_TTL_SECONDS")
    cost_guard_cache_max_entries: int = Field(64, ge=0, validation_alias="COST_GUARD_CACHE_MAX_ENTRIES")
    dataset_list_cache_ttl_seconds: int = Field(300, ge=0, le=3600, validation_alias="DATASET_LIST_CACHE_TTL_SECONDS")

    # --- Engagement Settings ---
    engagement_store_dir: str = Field("", validation_alias="ENGAGEMENT_STORE_DIR")
    engagement_mode_policy: str = Field("", validation_alias="ENGAGEMENT_MODE_POLICY")
    engagement_max_scope_items: int = Field(
        100,
        ge=1,
        le=1000,
        validation_alias="ENGAGEMENT_MAX_SCOPE_ITEMS",
    )

    # --- Endpoint Script Execution Settings ---
    script_run_enabled: bool = Field(False, validation_alias="SCRIPT_RUN_ENABLED")
    script_run_groups: str = Field("", validation_alias="SCRIPT_RUN_GROUPS")
    script_run_allowed_scripts: str = Field("[]", validation_alias="SCRIPT_RUN_ALLOWED_SCRIPTS")
    script_run_max_endpoints: int = Field(30, ge=1, le=200, validation_alias="SCRIPT_RUN_MAX_ENDPOINTS")
    script_run_daily_max_runs: int = Field(5, ge=0, validation_alias="SCRIPT_RUN_DAILY_MAX_RUNS")
    script_run_daily_max_endpoints: int = Field(100, ge=0, validation_alias="SCRIPT_RUN_DAILY_MAX_ENDPOINTS")
    script_run_elicitation_enabled: bool = Field(True, validation_alias="SCRIPT_RUN_ELICITATION_ENABLED")
    script_run_elicitation_timeout_seconds: int = Field(
        120,
        ge=1,
        validation_alias="SCRIPT_RUN_ELICITATION_TIMEOUT_SECONDS",
    )
    script_run_max_output_bytes_per_endpoint: int = Field(
        8192,
        ge=256,
        le=262144,
        validation_alias="SCRIPT_RUN_MAX_OUTPUT_BYTES_PER_ENDPOINT",
    )
    script_run_max_output_bytes: int = Field(
        65536,
        ge=1024,
        le=1048576,
        validation_alias="SCRIPT_RUN_MAX_OUTPUT_BYTES",
    )
    script_run_api_timeout_seconds: int = Field(
        30,
        ge=1,
        le=300,
        validation_alias="SCRIPT_RUN_API_TIMEOUT_SECONDS",
    )
    script_run_results_dir: str = Field("", validation_alias="SCRIPT_RUN_RESULTS_DIR")
    script_run_max_file_bytes: int = Field(
        52428800,
        ge=1024,
        le=1073741824,
        validation_alias="SCRIPT_RUN_MAX_FILE_BYTES",
    )
    script_run_allow_foreign_actions: bool = Field(False, validation_alias="SCRIPT_RUN_ALLOW_FOREIGN_ACTIONS")
    script_run_state_dir: str = Field("", validation_alias="SCRIPT_RUN_STATE_DIR")
    script_run_record_retention_days: int = Field(
        30,
        ge=1,
        le=3650,
        validation_alias="SCRIPT_RUN_RECORD_RETENTION_DAYS",
    )

    # --- Endpoint File Retrieval Settings ---
    file_retrieval_enabled: bool = Field(False, validation_alias="FILE_RETRIEVAL_ENABLED")
    file_retrieval_groups: str = Field("", validation_alias="FILE_RETRIEVAL_GROUPS")
    file_retrieval_results_dir: str = Field("", validation_alias="FILE_RETRIEVAL_RESULTS_DIR")
    file_retrieval_max_paths: int = Field(10, ge=1, le=20, validation_alias="FILE_RETRIEVAL_MAX_PATHS")
    file_retrieval_max_file_bytes: int = Field(
        52428800,
        ge=1024,
        le=1073741824,
        validation_alias="FILE_RETRIEVAL_MAX_FILE_BYTES",
    )
    file_retrieval_denied_paths: str = Field("[]", validation_alias="FILE_RETRIEVAL_DENIED_PATHS")
    file_retrieval_daily_max_actions: int = Field(10, ge=0, validation_alias="FILE_RETRIEVAL_DAILY_MAX_ACTIONS")

    # --- Response Action Settings (usecase.response_actions) ---
    # Each feature is off by default; when off its tools are not registered, not listed and refused.
    # profile_name of the XSIAM_CREDENTIAL_PROFILES entry every response action uses. Required when any
    # response action feature is on; the read-only default key is never used for these tools.
    response_action_credential_profile: str = Field("", validation_alias="RESPONSE_ACTION_CREDENTIAL_PROFILE")
    # AUDIT_LOG_FAIL_CLOSED can only fail when events are exported to the XSIAM HTTP collector; the
    # process log never refuses a write. Response actions therefore need the collector unless the
    # operator explicitly accepts process-log-only audit here.
    response_action_allow_process_log_audit: bool = Field(
        False, validation_alias="RESPONSE_ACTION_ALLOW_PROCESS_LOG_AUDIT"
    )
    # Endpoint names on this list are refused by isolate_endpoint, quarantine_file and restore_file.
    response_action_denied_endpoint_names: str = Field(
        "[]", validation_alias="RESPONSE_ACTION_DENIED_ENDPOINT_NAMES"
    )

    endpoint_isolation_enabled: bool = Field(False, validation_alias="ENDPOINT_ISOLATION_ENABLED")
    endpoint_isolation_groups: str = Field("", validation_alias="ENDPOINT_ISOLATION_GROUPS")
    endpoint_isolation_max_endpoints: int = Field(1, ge=1, le=10, validation_alias="ENDPOINT_ISOLATION_MAX_ENDPOINTS")
    endpoint_isolation_daily_max_actions: int = Field(
        5, ge=0, validation_alias="ENDPOINT_ISOLATION_DAILY_MAX_ACTIONS"
    )

    endpoint_release_enabled: bool = Field(False, validation_alias="ENDPOINT_RELEASE_ENABLED")
    endpoint_release_groups: str = Field("", validation_alias="ENDPOINT_RELEASE_GROUPS")
    endpoint_release_max_endpoints: int = Field(1, ge=1, le=10, validation_alias="ENDPOINT_RELEASE_MAX_ENDPOINTS")
    endpoint_release_daily_max_actions: int = Field(5, ge=0, validation_alias="ENDPOINT_RELEASE_DAILY_MAX_ACTIONS")

    file_quarantine_enabled: bool = Field(False, validation_alias="FILE_QUARANTINE_ENABLED")
    file_quarantine_groups: str = Field("", validation_alias="FILE_QUARANTINE_GROUPS")
    file_quarantine_max_endpoints: int = Field(10, ge=1, le=100, validation_alias="FILE_QUARANTINE_MAX_ENDPOINTS")
    file_quarantine_daily_max_actions: int = Field(10, ge=0, validation_alias="FILE_QUARANTINE_DAILY_MAX_ACTIONS")

    file_restore_enabled: bool = Field(False, validation_alias="FILE_RESTORE_ENABLED")
    file_restore_groups: str = Field("", validation_alias="FILE_RESTORE_GROUPS")
    file_restore_daily_max_actions: int = Field(10, ge=0, validation_alias="FILE_RESTORE_DAILY_MAX_ACTIONS")

    hash_blocklist_enabled: bool = Field(False, validation_alias="HASH_BLOCKLIST_ENABLED")
    hash_blocklist_groups: str = Field("", validation_alias="HASH_BLOCKLIST_GROUPS")
    hash_blocklist_max_hashes: int = Field(10, ge=1, le=100, validation_alias="HASH_BLOCKLIST_MAX_HASHES")
    hash_blocklist_daily_max_actions: int = Field(10, ge=0, validation_alias="HASH_BLOCKLIST_DAILY_MAX_ACTIONS")

    hash_allowlist_enabled: bool = Field(False, validation_alias="HASH_ALLOWLIST_ENABLED")
    hash_allowlist_groups: str = Field("", validation_alias="HASH_ALLOWLIST_GROUPS")
    hash_allowlist_max_hashes: int = Field(10, ge=1, le=100, validation_alias="HASH_ALLOWLIST_MAX_HASHES")
    hash_allowlist_daily_max_actions: int = Field(10, ge=0, validation_alias="HASH_ALLOWLIST_DAILY_MAX_ACTIONS")

    endpoint_scan_enabled: bool = Field(False, validation_alias="ENDPOINT_SCAN_ENABLED")
    endpoint_scan_groups: str = Field("", validation_alias="ENDPOINT_SCAN_GROUPS")
    endpoint_scan_max_endpoints: int = Field(10, ge=1, le=100, validation_alias="ENDPOINT_SCAN_MAX_ENDPOINTS")
    endpoint_scan_daily_max_actions: int = Field(10, ge=0, validation_alias="ENDPOINT_SCAN_DAILY_MAX_ACTIONS")

    case_update_enabled: bool = Field(False, validation_alias="CASE_UPDATE_ENABLED")
    case_update_groups: str = Field("", validation_alias="CASE_UPDATE_GROUPS")
    case_update_allowed_fields: str = Field("", validation_alias="CASE_UPDATE_ALLOWED_FIELDS")
    case_update_allowed_statuses: str = Field("", validation_alias="CASE_UPDATE_ALLOWED_STATUSES")
    case_update_allowed_resolve_reasons: str = Field("", validation_alias="CASE_UPDATE_ALLOWED_RESOLVE_REASONS")
    case_update_daily_max_actions: int = Field(50, ge=0, validation_alias="CASE_UPDATE_DAILY_MAX_ACTIONS")

    alert_update_enabled: bool = Field(False, validation_alias="ALERT_UPDATE_ENABLED")
    alert_update_groups: str = Field("", validation_alias="ALERT_UPDATE_GROUPS")
    alert_update_allowed_fields: str = Field("", validation_alias="ALERT_UPDATE_ALLOWED_FIELDS")
    alert_update_allowed_statuses: str = Field("", validation_alias="ALERT_UPDATE_ALLOWED_STATUSES")
    alert_update_allowed_resolve_reasons: str = Field("", validation_alias="ALERT_UPDATE_ALLOWED_RESOLVE_REASONS")
    alert_update_max_alerts: int = Field(10, ge=1, le=100, validation_alias="ALERT_UPDATE_MAX_ALERTS")
    alert_update_daily_max_actions: int = Field(50, ge=0, validation_alias="ALERT_UPDATE_DAILY_MAX_ACTIONS")

    # --- Tenant Pack and Learning Settings ---
    tenant_pack_dir: str = Field("", validation_alias="TENANT_PACK_DIR")
    learning_enabled: bool = Field(True, validation_alias="LEARNING_ENABLED")
    learning_schema_ttl_days: int = Field(30, ge=1, le=365, validation_alias="LEARNING_SCHEMA_TTL_DAYS")
    learning_cost_ttl_days: int = Field(90, ge=1, le=365, validation_alias="LEARNING_COST_TTL_DAYS")
    learning_max_entries_per_kind: int = Field(
        5000,
        ge=1,
        le=50000,
        validation_alias="LEARNING_MAX_ENTRIES_PER_KIND",
    )
    learning_verify_min_confirmations: int = Field(
        5,
        ge=1,
        le=1000,
        validation_alias="LEARNING_VERIFY_MIN_CONFIRMATIONS",
    )
    learning_verify_min_engagements: int = Field(3, ge=1, le=20, validation_alias="LEARNING_VERIFY_MIN_ENGAGEMENTS")
    learning_verify_min_days: int = Field(7, ge=0, le=365, validation_alias="LEARNING_VERIFY_MIN_DAYS")
    learning_cost_min_observations: int = Field(
        3,
        ge=1,
        le=100,
        validation_alias="LEARNING_COST_MIN_OBSERVATIONS",
    )
    learning_admin_groups: str = Field("Admin", validation_alias="LEARNING_ADMIN_GROUPS")
    learning_result_cache_enabled: bool = Field(False, validation_alias="LEARNING_RESULT_CACHE_ENABLED")
    learning_result_max_bytes: int = Field(
        262144,
        ge=1024,
        le=4194304,
        validation_alias="LEARNING_RESULT_MAX_BYTES",
    )
    learning_result_cache_max_bytes: int = Field(
        5242880,
        ge=1024,
        le=104857600,
        validation_alias="LEARNING_RESULT_CACHE_MAX_BYTES",
    )
    learning_journal_max_bytes: int = Field(
        67108864,
        ge=65536,
        le=1073741824,
        validation_alias="LEARNING_JOURNAL_MAX_BYTES",
    )

    # --- Learner Process Settings (schedules are UTC) ---
    learner_principal_id: str = Field("learning-service", validation_alias="LEARNER_PRINCIPAL_ID")
    learner_groups: str = Field("learner", validation_alias="LEARNER_GROUPS")
    learner_daily_unit_cap: float = Field(0.5, ge=0, le=100, validation_alias="LEARNER_DAILY_UNIT_CAP")
    learner_reserve_units: float = Field(20.0, ge=0, validation_alias="LEARNER_RESERVE_UNITS")
    learner_daily_quota_units: float = Field(0.0, ge=0, validation_alias="LEARNER_DAILY_QUOTA_UNITS")
    learner_engagement_close_sla_minutes: int = Field(
        15,
        ge=1,
        le=1440,
        validation_alias="LEARNER_ENGAGEMENT_CLOSE_SLA_MINUTES",
    )
    learner_engagement_idle_hours: int = Field(24, ge=1, le=720, validation_alias="LEARNER_ENGAGEMENT_IDLE_HOURS")
    learner_nightly_utc: str = Field("13:30", validation_alias="LEARNER_NIGHTLY_UTC")
    learner_weekly_utc: str = Field("MON 20:00", validation_alias="LEARNER_WEEKLY_UTC")
    learner_recalibration_max_ids: int = Field(
        100,
        ge=1,
        le=500,
        validation_alias="LEARNER_RECALIBRATION_MAX_IDS",
    )

    # --- Audit Settings ---
    audit_log_enabled: bool = Field(True, validation_alias="AUDIT_LOG_ENABLED")
    audit_log_emit_start_events: bool = Field(True, validation_alias="AUDIT_LOG_EMIT_START_EVENTS")
    audit_log_include_query_text: bool = Field(False, validation_alias="AUDIT_LOG_INCLUDE_QUERY_TEXT")
    audit_log_fail_closed: bool = Field(False, validation_alias="AUDIT_LOG_FAIL_CLOSED")
    audit_log_xsiam_http_collector_enabled: bool = Field(
        False,
        validation_alias="AUDIT_LOG_XSIAM_HTTP_COLLECTOR_ENABLED",
    )
    audit_log_xsiam_http_collector_url: str = Field(
        "",
        validation_alias="AUDIT_LOG_XSIAM_HTTP_COLLECTOR_URL",
    )
    audit_log_xsiam_http_collector_api_key: str = Field(
        "",
        validation_alias="AUDIT_LOG_XSIAM_HTTP_COLLECTOR_API_KEY",
    )
    audit_log_xsiam_http_collector_timeout_seconds: int = Field(
        10,
        validation_alias="AUDIT_LOG_XSIAM_HTTP_COLLECTOR_TIMEOUT_SECONDS",
    )

    # This configuration tells Pydantic to:
    # 1. Load variables from a file named '.env' (for local development).
    # 2. Ignore any extra environment variables that aren't defined in this class.
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    # --- Update Settings ---
    update_folder: str = Field(REMOTE_DIR.as_posix(), validation_alias="CORTEX_MCP_UPDATE_FOLDER")


# Global config instance
config = Settings()

def reload_config():
    """Reload the global config instance"""
    global config
    config = Settings()
    return config

def get_config():
    """Get the current config instance"""
    return config
