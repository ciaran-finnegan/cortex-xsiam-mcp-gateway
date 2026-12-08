"""Settings for the intent pilot. Only this package reads them, so a gateway process never holds the provider's key."""

from typing import Literal

from pydantic import Field, SecretStr, ValidationError
from pydantic_settings import BaseSettings, SettingsConfigDict

from intents.literals import DEFAULT_KEEP, LITERAL_TYPES
from usecase.identity import parse_csv


class IntentSettingsError(ValueError):
    """Names the settings that are missing or invalid, never their values."""

    def __init__(self, settings: list[str]):
        super().__init__(", ".join(settings))
        self.settings = settings


class IntentSettings(BaseSettings):
    provider_endpoint: str = Field("", validation_alias="INTENT_PROVIDER_ENDPOINT")
    provider_model: str = Field("", validation_alias="INTENT_PROVIDER_MODEL")
    provider_api_key: SecretStr = Field(SecretStr(""), validation_alias="INTENT_PROVIDER_API_KEY")
    provider_auth_header: str = Field("Authorization", validation_alias="INTENT_PROVIDER_AUTH_HEADER")
    provider_extra_body: str = Field("{}", validation_alias="INTENT_PROVIDER_EXTRA_BODY")
    provider_timeout_seconds: float = Field(120.0, gt=0, le=600, validation_alias="INTENT_PROVIDER_TIMEOUT_SECONDS")
    # Which adapter build_provider returns. chat_completions is the default so existing settings keep working.
    provider_kind: Literal["chat_completions", "bedrock"] = Field(
        "chat_completions", validation_alias="INTENT_PROVIDER_KIND"
    )
    # Amazon Bedrock only. Credentials come from the default chain (an ECS task role, say), never from a setting.
    bedrock_region: str = Field("ap-southeast-2", validation_alias="INTENT_BEDROCK_REGION")
    bedrock_role_arn: str = Field("", validation_alias="INTENT_BEDROCK_ROLE_ARN")
    bedrock_session_name: str = Field("cortex-xsiam-intents", validation_alias="INTENT_BEDROCK_SESSION_NAME")
    keep_literals: str = Field(",".join(DEFAULT_KEEP), validation_alias="INTENT_KEEP_LITERALS")
    session_gap_minutes: int = Field(30, ge=1, le=1440, validation_alias="INTENT_SESSION_GAP_MINUTES")
    # Skill proposals (python -m intents propose). The floors stop a gate being switched off by setting it to zero.
    proposal_min_engagements: int = Field(5, ge=2, le=100, validation_alias="PROPOSAL_MIN_ENGAGEMENTS")
    proposal_min_margin: float = Field(0.1, ge=0.01, le=1.0, validation_alias="PROPOSAL_MIN_MARGIN")
    proposal_max_model_calls: int = Field(2, ge=1, le=20, validation_alias="PROPOSAL_MAX_MODEL_CALLS")
    proposal_max_input_chars: int = Field(40_000, ge=4_000, le=400_000, validation_alias="PROPOSAL_MAX_INPUT_CHARS")
    proposal_expiry_days: int = Field(30, ge=1, le=180, validation_alias="PROPOSAL_EXPIRY_DAYS")

    model_config = SettingsConfigDict(env_file=".env", extra="ignore")


def load_settings() -> IntentSettings:
    try:
        return IntentSettings()
    except ValidationError as e:
        # The error text can echo a value, so only the setting names leave here.
        raise IntentSettingsError(sorted({str(error["loc"][0]) for error in e.errors() if error["loc"]})) from None


def kept_literals(settings: IntentSettings) -> frozenset[str]:
    kept = frozenset(parse_csv(settings.keep_literals))
    if not kept <= set(LITERAL_TYPES):
        raise IntentSettingsError(["INTENT_KEEP_LITERALS"])
    return kept
