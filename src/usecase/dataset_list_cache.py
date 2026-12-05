"""Short-lived, per-process cache of the tenant dataset list (the XSIAM ``get_datasets`` reply).

The list is tenant-wide as one XSIAM credential sees it, so entries are keyed by the credential
profile and a one-way fingerprint of the key the fetcher submits with, never by principal. A
principal on another profile never reads this profile's list, and a rotated key misses.

The cache holds the unfiltered list. Callers apply dataset policy per principal after reading
it, exactly as they do with a fresh reply, so a cached list never widens what a caller sees.
Credential eligibility is checked before every lookup, so a principal the broker now rejects is
not served. Failed or forbidden fetches are never cached. Only the fingerprint is kept; it is
never logged or returned.
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Awaitable, Callable
from typing import Any

from config.config import get_config
from entities.MCPContext import MCPContext
from usecase.cost_guard import _key_fingerprint, _lifespan_auth_headers
from usecase.credential_broker import select_xsiam_credentials
from usecase.xql_discovery import parse_dataset_reply

MAX_ENTRIES = 16

_cache: dict[tuple[str, str], tuple[float, tuple[dict[str, Any], ...]]] = {}


def reset() -> None:
    """Drop every cached list. For tests."""
    _cache.clear()


async def get_dataset_records(
    ctx: Any,
    principal: MCPContext,
    fetcher_factory: Callable[[Any], Awaitable[Any]],
) -> tuple[list[dict[str, Any]], bool]:
    """Return normalized ``get_datasets`` records, unfiltered by policy, and whether they came from the cache.

    ``fetcher_factory`` is the caller's ``get_fetcher``. Raises whatever the broker, the fetcher
    or ``parse_dataset_reply`` raises, so callers keep their existing unavailable paths.
    """
    # Eligibility first: raises CredentialBrokerError for a principal the broker now rejects.
    selection = select_xsiam_credentials(principal, _lifespan_auth_headers(ctx))
    fetcher = await fetcher_factory(ctx)
    ttl = get_config().dataset_list_cache_ttl_seconds
    key = await _cache_key(selection.profile_name, fetcher) if ttl > 0 else None
    now = time.monotonic()
    if key is not None:
        cached = _cache.get(key)
        if cached is not None and now - cached[0] < ttl:
            return [dict(record) for record in cached[1]], True
        _cache.pop(key, None)

    response = await fetcher.send_request("/xql/get_datasets", data={"request_data": {}})
    if not isinstance(response, dict):
        raise ValueError("Unexpected get_datasets response: expected a JSON object")
    if not isinstance(response.get("reply"), list):
        # An error envelope or a reply with no dataset list is a failed listing, not a tenant with
        # no datasets. Cached as empty, every dataset would read as unknown until the entry expired.
        raise ValueError("Unexpected get_datasets response: no dataset list in the reply")
    records = parse_dataset_reply(response)
    if key is not None:
        _store(key, (now, tuple(dict(record) for record in records)))
    return records, False


async def _cache_key(profile_name: str, fetcher: Any) -> tuple[str, str] | None:
    """Key by profile and the fetcher's own key, so the entry matches the credential actually used."""
    api_key = getattr(fetcher, "api_key", None)
    key_id = getattr(fetcher, "api_key_id", None)
    if not (api_key and key_id):
        return None
    # PBKDF2 takes a few milliseconds; run it off the event loop.
    fingerprint = await asyncio.to_thread(_key_fingerprint, key_id, api_key)
    return profile_name, fingerprint


def _store(key: tuple[str, str], value: tuple[float, tuple[dict[str, Any], ...]]) -> None:
    if key not in _cache and len(_cache) >= MAX_ENTRIES:
        _cache.pop(next(iter(_cache)))
    _cache[key] = value
