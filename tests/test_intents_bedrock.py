"""The Amazon Bedrock adapter of the intent pilot. Every AWS call is stubbed; nothing reaches AWS."""

from datetime import UTC, datetime, timedelta

import boto3
import pytest
from botocore.config import Config
from botocore.exceptions import NoCredentialsError, ReadTimeoutError
from botocore.stub import Stubber

from intents import provider as intent_provider
from intents.provider import (
    BedrockConverseProvider,
    ChatCompletionsProvider,
    ProviderError,
    assumed_role_credentials,
    build_provider,
)
from intents.settings import IntentSettings, IntentSettingsError, load_settings

MODEL = "au.anthropic.claude-opus-5-5"
# AWS's documentation example account, not a real one.
ROLE_ARN = "arn:aws:iam::111122223333:role/example-bedrock-invoke"


@pytest.fixture(autouse=True)
def _isolated(monkeypatch):
    for name in (
        "INTENT_PROVIDER_ENDPOINT",
        "INTENT_PROVIDER_MODEL",
        "INTENT_PROVIDER_API_KEY",
        "INTENT_PROVIDER_AUTH_HEADER",
        "INTENT_PROVIDER_EXTRA_BODY",
        "INTENT_PROVIDER_KIND",
        "INTENT_BEDROCK_REGION",
        "INTENT_BEDROCK_ROLE_ARN",
        "INTENT_BEDROCK_SESSION_NAME",
        "AWS_PROFILE",
        "AWS_SESSION_TOKEN",
    ):
        monkeypatch.delenv(name, raising=False)
    # Synthetic source credentials, so botocore never looks for real ones on this machine.
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "synthetic-source-key")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "synthetic-source-secret")
    monkeypatch.setenv("AWS_CONFIG_FILE", "/nonexistent")
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", "/nonexistent")


def _bedrock_env(monkeypatch, **overrides):
    values = {"INTENT_PROVIDER_KIND": "bedrock", "INTENT_PROVIDER_MODEL": MODEL, **overrides}
    for name, value in values.items():
        monkeypatch.setenv(name, value)


# --- Settings ---


def test_the_default_kind_is_chat_completions_so_existing_settings_keep_working(monkeypatch):
    monkeypatch.setenv("INTENT_PROVIDER_ENDPOINT", "https://model.example.test/v1")
    monkeypatch.setenv("INTENT_PROVIDER_MODEL", "m")
    monkeypatch.setenv("INTENT_PROVIDER_API_KEY", "k")

    settings = IntentSettings(_env_file=None)

    assert settings.provider_kind == "chat_completions"
    assert settings.bedrock_region == "ap-southeast-2"
    assert settings.bedrock_role_arn == ""
    assert isinstance(build_provider(settings), ChatCompletionsProvider)


def test_an_unknown_kind_is_named_and_refused(monkeypatch):
    monkeypatch.setenv("INTENT_PROVIDER_KIND", "openai")

    with pytest.raises(IntentSettingsError) as refused:
        load_settings()

    assert refused.value.settings == ["INTENT_PROVIDER_KIND"]


def test_a_bedrock_provider_is_built_without_any_aws_call(monkeypatch):
    _bedrock_env(monkeypatch, INTENT_BEDROCK_REGION="ap-southeast-4", INTENT_BEDROCK_ROLE_ARN=ROLE_ARN)

    def must_not_connect(*args, **kwargs):
        raise AssertionError("building the provider must not create an AWS session")

    monkeypatch.setattr(intent_provider.boto3, "Session", must_not_connect)

    provider = build_provider(IntentSettings(_env_file=None))

    assert isinstance(provider, BedrockConverseProvider)
    assert provider.model == MODEL
    assert provider.host == "bedrock-runtime.ap-southeast-4.amazonaws.com"
    assert provider._inference_config == {"maxTokens": 4096}


def test_max_tokens_and_sampling_come_from_the_extra_body(monkeypatch):
    _bedrock_env(monkeypatch, INTENT_PROVIDER_EXTRA_BODY='{"max_tokens": 800, "temperature": 0, "stop_sequences": ["END"]}')

    provider = build_provider(IntentSettings(_env_file=None))

    assert provider._inference_config == {"maxTokens": 800, "temperature": 0, "stopSequences": ["END"]}


@pytest.mark.parametrize(
    "model",
    ["anthropic.claude-opus-5-5", "au.anthropic.claude-sonnet-5-5", "global.anthropic.claude-haiku-5-5", "us-gov.anthropic.claude-opus-5-5-v1:0"],
)
def test_claude_model_ids_are_accepted(monkeypatch, model):
    _bedrock_env(monkeypatch, INTENT_PROVIDER_MODEL=model)

    assert build_provider(IntentSettings(_env_file=None)).model == model


@pytest.mark.parametrize(
    ("overrides", "refused_settings"),
    [
        # Only Anthropic Claude models, and never an ARN.
        ({"INTENT_PROVIDER_MODEL": ""}, ["INTENT_PROVIDER_MODEL"]),
        ({"INTENT_PROVIDER_MODEL": "amazon.nova-pro-v1:0"}, ["INTENT_PROVIDER_MODEL"]),
        ({"INTENT_PROVIDER_MODEL": "au.meta.llama4-maverick-17b-instruct-v1:0"}, ["INTENT_PROVIDER_MODEL"]),
        ({"INTENT_PROVIDER_MODEL": "anthropic.claude"}, ["INTENT_PROVIDER_MODEL"]),
        ({"INTENT_PROVIDER_MODEL": "evil.anthropic.claude-opus-5-5/../x"}, ["INTENT_PROVIDER_MODEL"]),
        (
            {"INTENT_PROVIDER_MODEL": "arn:aws:bedrock:ap-southeast-2:111122223333:application-inference-profile/abc"},
            ["INTENT_PROVIDER_MODEL"],
        ),
        # No static key and no URL: refused rather than silently ignored.
        ({"INTENT_PROVIDER_API_KEY": "static-key"}, ["INTENT_PROVIDER_API_KEY"]),
        ({"INTENT_PROVIDER_ENDPOINT": "https://model.example.test/v1"}, ["INTENT_PROVIDER_ENDPOINT"]),
        ({"INTENT_BEDROCK_REGION": "Sydney"}, ["INTENT_BEDROCK_REGION"]),
        ({"INTENT_BEDROCK_REGION": ""}, ["INTENT_BEDROCK_REGION"]),
        ({"INTENT_BEDROCK_ROLE_ARN": "arn:aws:iam::111122223333:user/someone"}, ["INTENT_BEDROCK_ROLE_ARN"]),
        ({"INTENT_BEDROCK_ROLE_ARN": "example-bedrock-invoke"}, ["INTENT_BEDROCK_ROLE_ARN"]),
        ({"INTENT_BEDROCK_SESSION_NAME": "has space"}, ["INTENT_BEDROCK_SESSION_NAME"]),
        ({"INTENT_BEDROCK_SESSION_NAME": "x" * 65}, ["INTENT_BEDROCK_SESSION_NAME"]),
        # The prompt is not the operator's to replace, and Converse takes only known inference fields.
        ({"INTENT_PROVIDER_EXTRA_BODY": '{"messages": []}'}, ["INTENT_PROVIDER_EXTRA_BODY"]),
        ({"INTENT_PROVIDER_EXTRA_BODY": '{"system": "x"}'}, ["INTENT_PROVIDER_EXTRA_BODY"]),
        ({"INTENT_PROVIDER_EXTRA_BODY": '{"max_tokens": true}'}, ["INTENT_PROVIDER_EXTRA_BODY"]),
        ({"INTENT_PROVIDER_EXTRA_BODY": '{"max_tokens": 0}'}, ["INTENT_PROVIDER_EXTRA_BODY"]),
        ({"INTENT_PROVIDER_EXTRA_BODY": '{"max_tokens": "800"}'}, ["INTENT_PROVIDER_EXTRA_BODY"]),
        ({"INTENT_PROVIDER_EXTRA_BODY": '{"temperature": 2}'}, ["INTENT_PROVIDER_EXTRA_BODY"]),
        ({"INTENT_PROVIDER_EXTRA_BODY": '{"stop_sequences": "END"}'}, ["INTENT_PROVIDER_EXTRA_BODY"]),
        ({"INTENT_PROVIDER_EXTRA_BODY": "not json"}, ["INTENT_PROVIDER_EXTRA_BODY"]),
        (
            {"INTENT_PROVIDER_MODEL": "gpt-5", "INTENT_PROVIDER_API_KEY": "static-key"},
            ["INTENT_PROVIDER_MODEL", "INTENT_PROVIDER_API_KEY"],
        ),
    ],
)
def test_partial_or_unsafe_bedrock_settings_are_named_and_refused(monkeypatch, overrides, refused_settings):
    _bedrock_env(monkeypatch, **overrides)

    with pytest.raises(IntentSettingsError) as refused:
        build_provider(IntentSettings(_env_file=None))

    assert refused.value.settings == refused_settings
    assert "static-key" not in str(refused.value)


# --- Credentials ---


def _issued(key, expires_in):
    return {
        "Credentials": {
            "AccessKeyId": key,
            "SecretAccessKey": f"{key}-secret",
            "SessionToken": f"{key}-token-{'x' * 16}",
            "Expiration": datetime.now(UTC) + expires_in,
        },
        "AssumedRoleUser": {"AssumedRoleId": "AROAEXAMPLE:cortex-xsiam-intents", "Arn": "arn:aws:sts::111122223333:assumed-role/x/y"},
    }


def _sts():
    return boto3.Session(region_name="ap-southeast-2").client("sts")


def test_the_role_is_assumed_on_first_use_only():
    sts = _sts()
    expected = {"RoleArn": ROLE_ARN, "RoleSessionName": "cortex-xsiam-intents", "DurationSeconds": 3600}
    with Stubber(sts) as stubber:
        stubber.add_response("assume_role", _issued("ASIAFIRSTEXAMPLE", timedelta(hours=1)), expected)

        credentials = assumed_role_credentials(sts, ROLE_ARN, "cortex-xsiam-intents")
        assert stubber._queue  # Nothing fetched yet.

        assert credentials.get_frozen_credentials().access_key == "ASIAFIRSTEXAMPLE"
        assert credentials.get_frozen_credentials().access_key == "ASIAFIRSTEXAMPLE"
        stubber.assert_no_pending_responses()


def test_assumed_credentials_are_refreshed_before_they_expire():
    sts = _sts()
    with Stubber(sts) as stubber:
        # Inside botocore's 15 minute advisory window, outside its 10 minute mandatory one.
        stubber.add_response("assume_role", _issued("ASIASOONEXPIRINGEXAMPLE", timedelta(minutes=12)))
        stubber.add_response("assume_role", _issued("ASIAREFRESHEDEXAMPLE", timedelta(hours=1)))

        credentials = assumed_role_credentials(sts, ROLE_ARN, "cortex-xsiam-intents")

        assert credentials.get_frozen_credentials().access_key == "ASIASOONEXPIRINGEXAMPLE"
        assert credentials.get_frozen_credentials().access_key == "ASIAREFRESHEDEXAMPLE"
        assert credentials.get_frozen_credentials().access_key == "ASIAREFRESHEDEXAMPLE"
        stubber.assert_no_pending_responses()


def test_a_role_arn_makes_the_session_use_assumed_credentials():
    session = intent_provider._bedrock_session("ap-southeast-2", ROLE_ARN, "cortex-xsiam-intents")

    assert session.get_credentials().method == "sts-assume-role"
    assert session.region_name == "ap-southeast-2"


def test_without_a_role_the_default_chain_is_used():
    session = intent_provider._bedrock_session("ap-southeast-2", "", "cortex-xsiam-intents")

    assert session.get_credentials().method == "env"


def test_the_client_has_the_configured_region_and_timeouts():
    provider = BedrockConverseProvider(
        model=MODEL,
        region="ap-southeast-4",
        role_arn="",
        session_name="cortex-xsiam-intents",
        inference_config={"maxTokens": 4096},
        timeout_seconds=45.0,
    )

    client = provider._client_factory()

    assert client.meta.region_name == "ap-southeast-4"
    assert client.meta.endpoint_url == "https://bedrock-runtime.ap-southeast-4.amazonaws.com"
    assert client.meta.config.read_timeout == 45.0
    assert client.meta.config.connect_timeout == intent_provider.CONNECT_TIMEOUT_SECONDS


# --- Request and reply ---


def _client():
    # One attempt, so a stubbed error is not retried into the next stubbed response.
    return boto3.Session(region_name="ap-southeast-2").client(
        "bedrock-runtime", config=Config(retries={"total_max_attempts": 1})
    )


def _provider(client, **overrides):
    settings = {
        "model": MODEL,
        "region": "ap-southeast-2",
        "role_arn": "",
        "session_name": "cortex-xsiam-intents",
        "inference_config": {"maxTokens": 800},
        "timeout_seconds": 30.0,
        "client_factory": lambda: client,
        **overrides,
    }
    return BedrockConverseProvider(**settings)


def _reply(content=None, stop_reason="end_turn"):
    return {
        "output": {"message": {"role": "assistant", "content": [{"text": "hello"}] if content is None else content}},
        "stopReason": stop_reason,
        "usage": {"inputTokens": 1, "outputTokens": 1, "totalTokens": 2},
        "metrics": {"latencyMs": 1},
    }


def test_the_request_holds_the_system_prompt_the_user_turn_and_the_inference_config():
    client = _client()
    with Stubber(client) as stubber:
        stubber.add_response(
            "converse",
            _reply(),
            {
                "modelId": MODEL,
                "system": [{"text": "sys"}],
                "messages": [{"role": "user", "content": [{"text": "usr"}]}],
                "inferenceConfig": {"maxTokens": 800},
            },
        )

        assert _provider(client).complete("sys", "usr") == "hello"
        stubber.assert_no_pending_responses()


def test_text_blocks_are_joined_and_other_blocks_skipped():
    client = _client()
    with Stubber(client) as stubber:
        content = [{"reasoningContent": {"reasoningText": {"text": "thinking"}}}, {"text": '{"a": '}, {"text": "1}"}]
        stubber.add_response("converse", _reply(content))

        assert _provider(client).complete("sys", "usr") == '{"a": 1}'


def test_the_client_is_created_once():
    client = _client()
    created = []

    def factory():
        created.append(1)
        return client

    provider = _provider(client, client_factory=factory)
    with Stubber(client) as stubber:
        stubber.add_response("converse", _reply())
        stubber.add_response("converse", _reply())
        provider.complete("s", "u")
        provider.complete("s", "u")

    assert created == [1]


@pytest.mark.parametrize(
    ("reply", "code"),
    [
        (_reply([]), "unexpected_reply_shape"),
        (_reply([{"reasoningContent": {"reasoningText": {"text": "only thinking"}}}]), "unexpected_reply_shape"),
        (_reply(stop_reason="max_tokens"), "stopped_max_tokens"),
        (_reply(stop_reason="guardrail_intervened"), "stopped_guardrail_intervened"),
        (_reply(stop_reason="content_filtered"), "stopped_content_filtered"),
        (_reply([{"text": "x" * (intent_provider.MAX_REPLY_BYTES + 1)}]), "reply_too_large"),
    ],
)
def test_an_unusable_reply_is_reported_by_a_short_code(reply, code):
    client = _client()
    with Stubber(client) as stubber:
        stubber.add_response("converse", reply)

        with pytest.raises(ProviderError) as failed:
            _provider(client).complete("sys", "usr")

    assert failed.value.code == code


@pytest.mark.parametrize("reply", [{}, {"output": None, "stopReason": "end_turn"}, {"output": {"message": {"content": "text"}}, "stopReason": "end_turn"}, None])
def test_a_malformed_reply_object_is_an_unexpected_shape(reply):
    assert pytest.raises(ProviderError, intent_provider._converse_text, reply).value.code == "unexpected_reply_shape"


@pytest.mark.parametrize(
    ("error_code", "status", "code"),
    [
        ("AccessDeniedException", 403, "AccessDeniedException"),
        ("ThrottlingException", 429, "ThrottlingException"),
        ("ValidationException", 400, "ValidationException"),
        ("ModelTimeoutException", 408, "ModelTimeoutException"),
        ("not a code: query text here", 500, "http_500"),
    ],
)
def test_aws_errors_are_reported_by_their_code_and_never_their_message(error_code, status, code):
    client = _client()
    with Stubber(client) as stubber:
        stubber.add_client_error(
            "converse", service_error_code=error_code, service_message="echo of the prompt sys usr", http_status_code=status
        )

        with pytest.raises(ProviderError) as failed:
            _provider(client).complete("sys", "usr")

    assert failed.value.code == code
    assert "echo" not in str(failed.value)
    assert failed.value.__cause__ is None


@pytest.mark.parametrize(
    ("error", "code"),
    [
        (NoCredentialsError(), "NoCredentialsError"),
        (ReadTimeoutError(endpoint_url="bedrock-runtime.ap-southeast-2.amazonaws.com"), "ReadTimeoutError"),
    ],
)
def test_transport_and_credential_failures_are_reported_by_class_name(error, code):
    def converse(**kwargs):
        raise error

    client = type("Client", (), {"converse": staticmethod(converse)})()

    with pytest.raises(ProviderError) as failed:
        _provider(client).complete("sys", "usr")

    assert failed.value.code == code


def test_a_failed_role_assumption_is_a_provider_error_not_a_crash():
    sts = _sts()

    def factory():
        session = intent_provider._bedrock_session("ap-southeast-2", ROLE_ARN, "cortex-xsiam-intents")
        session._session._credentials = assumed_role_credentials(sts, ROLE_ARN, "cortex-xsiam-intents")
        return session.client("bedrock-runtime", config=Config(retries={"total_max_attempts": 1}))

    with Stubber(sts) as stubber:
        stubber.add_client_error("assume_role", service_error_code="AccessDenied", http_status_code=403)

        with pytest.raises(ProviderError) as failed:
            _provider(None, client_factory=factory).complete("sys", "usr")

    assert failed.value.code == "AccessDenied"
