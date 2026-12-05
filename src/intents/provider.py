"""The inference provider of the intent pilot: an interface and two adapters.

There is no default vendor and no built-in endpoint. ``INTENT_PROVIDER_KIND`` picks the adapter:

- ``chat_completions`` (the default) speaks the chat-completions JSON format that most providers and
  internal AI gateways accept, to whatever URL the operator sets.
- ``bedrock`` calls the Amazon Bedrock Converse API in the configured region, with credentials from
  the default chain, optionally through one assumed role. It accepts only Anthropic Claude models.

To reach something else, implement ``LabelProvider`` and return it from ``build_provider``.

Nothing outside this package imports this module, which keeps the guarantee that the gateway and
the learner call no model.
"""

import json
import re
from collections.abc import Callable
from typing import Any, Protocol
from urllib.parse import urlsplit

import boto3
import botocore.session
import requests
from botocore.config import Config
from botocore.credentials import DeferredRefreshableCredentials
from botocore.exceptions import BotoCoreError, ClientError

from intents.settings import IntentSettings, IntentSettingsError

MAX_REPLY_BYTES = 1024 * 1024
CONNECT_TIMEOUT_SECONDS = 10.0
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})


class ProviderError(RuntimeError):
    """A failed call, with a short code. It never carries the request, the reply or the credential."""

    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


class LabelProvider(Protocol):
    host: str
    model: str

    def complete(self, system: str, user: str) -> str:
        """The model's reply text. Raises ProviderError when there is none."""


class ChatCompletionsProvider:
    def __init__(
        self,
        *,
        endpoint: str,
        model: str,
        api_key: str,
        auth_header: str,
        extra_body: dict[str, Any],
        timeout_seconds: float,
    ):
        self.endpoint = endpoint
        self.host = urlsplit(endpoint).hostname or ""
        self.model = model
        self._headers = {"Content-Type": "application/json"}
        if api_key:
            self._headers[auth_header] = f"Bearer {api_key}" if auth_header.lower() == "authorization" else api_key
        self._extra_body = extra_body
        self._timeout = (CONNECT_TIMEOUT_SECONDS, timeout_seconds)

    def complete(self, system: str, user: str) -> str:
        body = {
            **self._extra_body,
            "model": self.model,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}],
        }
        try:
            # A redirect would carry query text, and maybe the credential, to a host nobody configured.
            response = requests.post(
                self.endpoint, json=body, headers=self._headers, timeout=self._timeout, allow_redirects=False
            )
        except requests.RequestException as e:
            raise ProviderError(type(e).__name__) from None
        if response.status_code != 200:
            raise ProviderError(f"http_{response.status_code}")
        if len(response.content) > MAX_REPLY_BYTES:
            raise ProviderError("reply_too_large")
        try:
            content = response.json()["choices"][0]["message"]["content"]
        except (ValueError, KeyError, IndexError, TypeError):
            raise ProviderError("unexpected_reply_shape") from None
        if not isinstance(content, str):
            raise ProviderError("unexpected_reply_shape")
        return content


# --- Amazon Bedrock ---

# An Anthropic Claude model id, bare or behind a cross-region inference profile prefix such as
# ``au.``, ``us.`` or ``global.``. ARNs are refused: they carry an account id, and an application
# inference profile ARN does not say which model it serves.
_CLAUDE_MODEL_ID = re.compile(r"^(?:[a-z]{2,6}(?:-[a-z]+)?\.)?anthropic\.claude-[a-z0-9][a-z0-9.:-]{0,120}$")
_AWS_REGION = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d{1,2}$")
_ROLE_ARN = re.compile(r"^arn:aws(?:-[a-z]+)*:iam::\d{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$")
_SESSION_NAME = re.compile(r"^[A-Za-z0-9+=,.@_-]{2,64}$")
_ERROR_CODE = re.compile(r"^[A-Za-z][A-Za-z0-9_.]{0,63}$")
# Extra-body keys the Converse API takes, and the inferenceConfig field each becomes.
_BEDROCK_INFERENCE_KEYS = {
    "max_tokens": "maxTokens",
    "temperature": "temperature",
    "top_p": "topP",
    "stop_sequences": "stopSequences",
}
DEFAULT_BEDROCK_MAX_TOKENS = 4096
ASSUMED_ROLE_SECONDS = 3600
_FINISHED = frozenset({"end_turn", "stop_sequence"})


def assumed_role_credentials(sts_client: Any, role_arn: str, session_name: str) -> DeferredRefreshableCredentials:
    """Credentials for ``role_arn``, fetched on first use and fetched again before they expire.

    botocore refreshes them once they are within 15 minutes of expiry, and must do so within 10, so a
    long nightly run never sends a request with an expired session. ``sts_client`` signs with the
    source credentials, normally the ECS task role from the default chain.
    """

    def fetch() -> dict[str, str]:
        issued = sts_client.assume_role(
            RoleArn=role_arn, RoleSessionName=session_name, DurationSeconds=ASSUMED_ROLE_SECONDS
        )["Credentials"]
        return {
            "access_key": issued["AccessKeyId"],
            "secret_key": issued["SecretAccessKey"],
            "token": issued["SessionToken"],
            "expiry_time": issued["Expiration"].isoformat(),
        }

    return DeferredRefreshableCredentials(refresh_using=fetch, method="sts-assume-role")


def _bedrock_session(region: str, role_arn: str, session_name: str) -> Any:
    """A boto3 session on the default credential chain, or on one role assumed from it."""
    source = boto3.Session(region_name=region)
    if not role_arn:
        return source
    # botocore's default STS endpoint is the regional one, so the call stays in the region chosen.
    sts = source.client("sts", region_name=region)
    assumed = botocore.session.get_session()
    # boto3 has no public setter for refreshable credentials; this is the documented botocore pattern.
    assumed._credentials = assumed_role_credentials(sts, role_arn, session_name)
    return boto3.Session(botocore_session=assumed, region_name=region)


class BedrockConverseProvider:
    """Anthropic Claude on Amazon Bedrock through the Converse API. No static key is ever configured."""

    def __init__(
        self,
        *,
        model: str,
        region: str,
        role_arn: str,
        session_name: str,
        inference_config: dict[str, Any],
        timeout_seconds: float,
        client_factory: Callable[[], Any] | None = None,
    ):
        self.model = model
        self.region = region
        # What audit events record as provider_host; the endpoint is fixed by the region.
        self.host = f"bedrock-runtime.{region}.amazonaws.com"
        self._inference_config = inference_config
        self._config = Config(
            region_name=region,
            connect_timeout=CONNECT_TIMEOUT_SECONDS,
            read_timeout=timeout_seconds,
            retries={"mode": "standard", "total_max_attempts": 3},
        )
        self._client_factory = client_factory or (
            lambda: _bedrock_session(region, role_arn, session_name).client("bedrock-runtime", config=self._config)
        )
        self._client: Any = None

    def complete(self, system: str, user: str) -> str:
        try:
            if self._client is None:
                self._client = self._client_factory()
            response = self._client.converse(
                modelId=self.model,
                system=[{"text": system}],
                messages=[{"role": "user", "content": [{"text": user}]}],
                inferenceConfig=self._inference_config,
            )
        except ClientError as e:
            raise ProviderError(_client_error_code(e)) from None
        except BotoCoreError as e:
            # Covers missing credentials, timeouts and connection failures. Only the class name leaves.
            raise ProviderError(type(e).__name__) from None
        return _converse_text(response)


def _client_error_code(error: ClientError) -> str:
    """AWS's error code (``AccessDeniedException``, ``ThrottlingException``), else the HTTP status."""
    response = error.response if isinstance(error.response, dict) else {}
    code = (response.get("Error") or {}).get("Code")
    if isinstance(code, str) and _ERROR_CODE.match(code):
        return code
    status = (response.get("ResponseMetadata") or {}).get("HTTPStatusCode")
    return f"http_{status}" if isinstance(status, int) else "ClientError"


def _converse_text(response: Any) -> str:
    try:
        stop_reason = response.get("stopReason")
        blocks = response["output"]["message"]["content"]
    except (AttributeError, KeyError, TypeError):
        raise ProviderError("unexpected_reply_shape") from None
    if stop_reason not in _FINISHED:
        # max_tokens, guardrail_intervened, content_filtered, tool_use: no complete answer to parse.
        reason = stop_reason if isinstance(stop_reason, str) and _ERROR_CODE.match(stop_reason) else "unknown"
        raise ProviderError(f"stopped_{reason}")
    if not isinstance(blocks, list):
        raise ProviderError("unexpected_reply_shape")
    texts = [block["text"] for block in blocks if isinstance(block, dict) and "text" in block]
    if not texts or not all(isinstance(text, str) for text in texts):
        raise ProviderError("unexpected_reply_shape")
    content = "".join(texts)
    if len(content.encode("utf-8")) > MAX_REPLY_BYTES:
        raise ProviderError("reply_too_large")
    return content


def _bedrock_inference_config(settings: IntentSettings) -> dict[str, Any] | None:
    """INTENT_PROVIDER_EXTRA_BODY as Converse inferenceConfig. None when it holds anything else."""
    try:
        extra = json.loads(settings.provider_extra_body)
    except json.JSONDecodeError:
        return None
    if not isinstance(extra, dict) or not set(extra) <= set(_BEDROCK_INFERENCE_KEYS):
        return None
    max_tokens = extra.get("max_tokens", DEFAULT_BEDROCK_MAX_TOKENS)
    if isinstance(max_tokens, bool) or not isinstance(max_tokens, int) or not 1 <= max_tokens <= 128_000:
        return None
    for key in ("temperature", "top_p"):
        value = extra.get(key, 0.0)
        if isinstance(value, bool) or not isinstance(value, int | float) or not 0.0 <= value <= 1.0:
            return None
    stops = extra.get("stop_sequences", [])
    if not isinstance(stops, list) or not all(isinstance(stop, str) and stop for stop in stops):
        return None
    return {_BEDROCK_INFERENCE_KEYS[key]: value for key, value in {**extra, "max_tokens": max_tokens}.items()}


def _build_bedrock(settings: IntentSettings) -> BedrockConverseProvider:
    problems = []
    # The chat-completions credential and URL mean nothing here. Refuse them rather than ignore them,
    # so nobody believes a static key is in use.
    if settings.provider_endpoint:
        problems.append("INTENT_PROVIDER_ENDPOINT")
    if not _CLAUDE_MODEL_ID.match(settings.provider_model):
        problems.append("INTENT_PROVIDER_MODEL")
    if settings.provider_api_key.get_secret_value():
        problems.append("INTENT_PROVIDER_API_KEY")
    inference_config = _bedrock_inference_config(settings)
    if inference_config is None:
        problems.append("INTENT_PROVIDER_EXTRA_BODY")
    if not _AWS_REGION.match(settings.bedrock_region):
        problems.append("INTENT_BEDROCK_REGION")
    if settings.bedrock_role_arn and not _ROLE_ARN.match(settings.bedrock_role_arn):
        problems.append("INTENT_BEDROCK_ROLE_ARN")
    if not _SESSION_NAME.match(settings.bedrock_session_name):
        problems.append("INTENT_BEDROCK_SESSION_NAME")
    if problems:
        raise IntentSettingsError(problems)
    return BedrockConverseProvider(
        model=settings.provider_model,
        region=settings.bedrock_region,
        role_arn=settings.bedrock_role_arn,
        session_name=settings.bedrock_session_name,
        inference_config=inference_config or {},
        timeout_seconds=settings.provider_timeout_seconds,
    )


# --- Selection ---


def _endpoint_allowed(endpoint: str) -> bool:
    parts = urlsplit(endpoint)
    if parts.username or parts.password or not parts.hostname:
        return False
    return parts.scheme == "https" or (parts.scheme == "http" and parts.hostname in _LOOPBACK_HOSTS)


def _extra_body(settings: IntentSettings) -> dict[str, Any] | None:
    try:
        extra = json.loads(settings.provider_extra_body)
    except json.JSONDecodeError:
        return None
    return extra if isinstance(extra, dict) and not {"model", "messages"} & set(extra) else None


def build_provider(settings: IntentSettings) -> LabelProvider:
    """The provider the operator configured. Raises IntentSettingsError naming what is missing or invalid.

    Building one makes no network call: a Bedrock role is assumed on the first ``complete``.
    """
    if settings.provider_kind == "bedrock":
        return _build_bedrock(settings)
    problems = []
    if not _endpoint_allowed(settings.provider_endpoint):
        problems.append("INTENT_PROVIDER_ENDPOINT")
    if not settings.provider_model:
        problems.append("INTENT_PROVIDER_MODEL")
    api_key = settings.provider_api_key.get_secret_value()
    is_loopback = urlsplit(settings.provider_endpoint).hostname in _LOOPBACK_HOSTS
    if not api_key and not is_loopback:
        problems.append("INTENT_PROVIDER_API_KEY")
    extra_body = _extra_body(settings)
    if extra_body is None:
        problems.append("INTENT_PROVIDER_EXTRA_BODY")
    if problems:
        raise IntentSettingsError(problems)
    return ChatCompletionsProvider(
        endpoint=settings.provider_endpoint,
        model=settings.provider_model,
        api_key=api_key,
        auth_header=settings.provider_auth_header,
        extra_body=extra_body or {},
        timeout_seconds=settings.provider_timeout_seconds,
    )
