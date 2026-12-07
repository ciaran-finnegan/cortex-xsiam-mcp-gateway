import io
import logging
import os

from fastmcp import Context

from config.config import get_config
from entities.MCPContext import MCPContext
from pkg.client import PAPIClient
from pkg.util import get_papi_auth_headers, get_papi_url
from usecase.credential_broker import select_named_profile, select_xsiam_credentials
from usecase.identity import resolve_mcp_context

logger = logging.getLogger(__name__)

class Fetcher:
    """
    Fetcher class for interacting with public API endpoints.
    """

    def __init__(self, url: str, api_key: str, api_key_id: str) -> None:
        """
        Initialize the Fetcher with a URL and an API key for authentication.

        Args:
            url (str): The url of the public API.
            api_key (str): The API key to use with the public API
            api_key_id (str): The API key ID to use with the public API
        """
        self.url = url
        self.api_key = api_key
        self.api_key_id = api_key_id

    async def send_request(self, path: str, method: str = "POST", data: dict | str | None = None, headers: dict | None = None, omit_papi_prefix: bool = False, stream: bool = False) -> dict | io.BytesIO:
        """
        Send an HTTP request to the public API.

        Automatically prepends the public API v1 path prefix unless omit_papi_prefix is True.
        Delegates the actual request to the underlying PAPIClient.

        Args:
            path (str): The API endpoint path to send the request to.
            method (str, optional): The HTTP method to use. Defaults to "POST".
            data (dict | str, optional): The request payload data. Defaults to None.
            headers (dict, optional): Additional HTTP headers to include. Defaults to None.
            omit_papi_prefix (bool, optional): Whether to skip adding the /public_api/v1 prefix. Defaults to False.
            stream (bool, optional): Whether to stream response. Defaults to False.

        Returns:
            dict: The response from the request.
        """
        if not omit_papi_prefix:
            # Add the API path
            if "/public_api/v1" not in path and "/public_api/v1/" not in path:
                path = os.path.join("/public_api/v1", path.lstrip("/"))

        request_headers = get_papi_auth_headers(self.api_key, self.api_key_id)
        if headers:
            request_headers.update(headers)
        async with PAPIClient(self.url, request_headers) as client:
            if stream:
                result = await client.stream(method, path, data=data)
            else:
                result = await client.request(method, path, json=data)

        return result


async def get_fetcher(ctx: Context) -> Fetcher:
    """
    Create and configure a Fetcher instance with authentication credentials.

    Retrieves authentication credentials from the context lifespan or environment variables,
    creates a new Fetcher instance, and stores it in the context state.

    Args:
        ctx (Context): The FastMCP context containing request and lifespan information.

    Returns:
        Fetcher: A configured Fetcher instance ready to make API requests.
    """
    config = get_config()
    url = get_papi_url(config.papi_url_env_key)
    lifespan: MCPContext = ctx.request_context.lifespan_context
    principal = resolve_mcp_context(ctx)
    selection = select_xsiam_credentials(principal, lifespan.auth_headers)
    api_key = selection.auth_headers.get("Authorization")
    xdr_id = selection.auth_headers.get("X-XDR-AUTH-ID")
    if not (api_key and xdr_id):
        api_key = config.papi_auth_header_key
        xdr_id = config.papi_auth_id_key

    logger.info("Creating new fetcher with credential profile %s", selection.profile_name)
    # Both values describe this request only. Request-scoped state keeps a later
    # tool call in the same session from inheriting a stale credential profile.
    await ctx.set_state(
        "xsiam_credential_profile",
        {
            "profile_name": selection.profile_name,
            "matched_group": selection.matched_group,
        },
        serializable=False,
    )
    fetcher = Fetcher(url, api_key, xdr_id)
    await ctx.set_state("fetcher", fetcher, serializable=False)
    return fetcher


async def get_fetcher_for_profile(ctx: Context, profile_name: str) -> Fetcher:
    """A Fetcher using the named credential profile only. Never falls back to the default key.

    Raises CredentialBrokerError when the broker is off or the profile is missing, incomplete, ambiguous
    or not marked ``"write_capable": true``.
    """
    config = get_config()
    url = get_papi_url(config.papi_url_env_key)
    # Only response actions use a named profile, and they write: the profile must be marked write-capable.
    selection = select_named_profile(profile_name, require_write_capable=True)
    logger.info("Creating new fetcher with credential profile %s", selection.profile_name)
    await ctx.set_state(
        "xsiam_credential_profile",
        {"profile_name": selection.profile_name, "matched_group": selection.matched_group},
        serializable=False,
    )
    return Fetcher(url, selection.auth_headers["Authorization"], selection.auth_headers["X-XDR-AUTH-ID"])
