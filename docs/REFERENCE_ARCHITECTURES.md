# Reference Architectures

Three ways to put the gateway in front of users, with the settings each one
needs, where the trust boundaries sit, what the audit log records about the
caller, and what each one cannot do. This page extends
[Enterprise Deployment](ENTERPRISE_DEPLOYMENT.md), which holds the general
design and the minimum production requirements. For container examples, see
[Deployment Examples](DEPLOYMENT_EXAMPLES.md). For a review before go-live, see the
[Security Review Checklist](SECURITY_REVIEW_CHECKLIST.md).

| | A. Direct Entra | B. Behind an AI gateway | C. Static API keys |
| --- | --- | --- | --- |
| `MCP_IDENTITY_AUTH_MODE` | `entra` | `gateway` (or `entra_or_gateway`) | `api_key` |
| Who proves who the user is | Entra ID, checked by the gateway | The AI gateway, trusted by shared secret | The key registry the operator keeps |
| Fit | Production | Production, where an AI gateway already exists | A small test group, before Entra is ready |

All three share these facts, taken from the code:

- The gateway serves the MCP path (`MCP_PATH`, default `/api/v1/stream/mcp`) and
  `GET /ping/`. I listed the application's routes and there are no others. In
  particular there is **no OAuth discovery**: no `/.well-known/` document for
  protected resource metadata, no authorization server metadata, no client
  registration.
- A request that fails identity gets `401` with a JSON body
  `{"error": "invalid_token", "error_description": ...}` and the header
  `WWW-Authenticate: Bearer error="invalid_token"`. The header carries no
  `resource_metadata` pointer.
- `/ping/` needs no identity. Everything else needs it before the request
  reaches MCP.
- The gateway listens on plain HTTP. TLS ends in front of it.
- Identity gives the gateway a principal id and a list of groups. Tool policy,
  dataset policy, raw XQL privilege and the credential broker all read groups
  from that list. Without identity (`none`) there is only
  `LOG_SEARCH_DEFAULT_GROUPS`, which is for stdio development.
- XSIAM sees the gateway's API key, or the key of the credential profile
  selected by group (`XSIAM_CREDENTIAL_BROKER_ENABLED`,
  `XSIAM_CREDENTIAL_PROFILES`). It never sees the user. The user is named only in
  the gateway's audit events.
- An audit event names the principal id and groups (`principal.id`,
  `principal.groups`), the engagement mode and case, and the credential profile
  name. It does **not** record which identity mode or token issuer the call came
  through, the Entra tenant, or an API key id. The code has those values and
  uses them to bind continuation cursors, but `create_tool_audit_event` does not
  write them.
- Run one gateway process. See
  [Deployment Examples](DEPLOYMENT_EXAMPLES.md#exactly-one-replica).

## What MCP clients get from the gateway

Because the gateway offers no discovery, an MCP client that expects to find the
authorization server by itself, from a `401` or a well-known document, cannot do
that here. The token has to come from somewhere else:

- a client or wrapper that is configured with the Entra application and gets
  the token itself, then sends `Authorization: Bearer <token>` on every request;
- an AI gateway or proxy that holds the user's session and sends the gateway's
  headers (architecture B);
- a static key sent as a bearer token (architecture C).

Whether a particular client (Claude Code, Codex, Copilot Studio and others) can
send a static bearer header, run an Entra flow for a non-discoverable server, or
sit behind an AI gateway differs by client and version. This repository does not
test any of them against Entra or an AI gateway, and the roadmap item "validate
Entra, gateway, dataset policy, tool policy, credential broker, and audit export
against a non-production XSIAM tenant" is still open. Treat client behaviour as
unverified until you have tested it.

## A. Direct Entra ID token validation

The client gets an Entra access token for the gateway's application and sends it
to the gateway. The gateway checks the token itself. No AI gateway is needed.

```mermaid
flowchart LR
  subgraph Users["Users and agents"]
    Client["MCP client"]
  end
  subgraph Identity["Identity provider"]
    Entra["Entra ID<br/>token endpoint and signing keys"]
  end
  subgraph Edge["Edge you operate"]
    TLS["TLS proxy, ingress<br/>or internal load balancer"]
  end
  subgraph Service["Gateway service, one process"]
    MW["Identity middleware<br/>entra mode"]
    Policy["Tool, dataset and raw XQL policy"]
    Broker["Credential broker, optional"]
    Audit["Audit events"]
  end
  subgraph Tenant["Cortex XSIAM"]
    API["Public API"]
    Coll["HTTP log collector"]
  end

  Client -->|"1. sign in, get token"| Entra
  Client -->|"2. HTTPS, Bearer token"| TLS
  TLS -->|"3. HTTP"| MW
  MW -.->|"fetch signing keys"| Entra
  MW --> Policy --> Broker -->|"4. API key by group"| API
  MW --> Audit --> Coll
```

### Settings

| Setting | Value or default | Notes |
| --- | --- | --- |
| `MCP_TRANSPORT` | `streamable-http` | |
| `MCP_IDENTITY_AUTH_MODE` | `entra` | |
| `ENTRA_AUDIENCE` | the application id URI, for example `api://your-mcp-app-registration` | Required: the gateway rejects every token without it. |
| `ENTRA_TENANT_ID` | your tenant id | Builds the default issuer `https://login.microsoftonline.com/<tenant>/v2.0` and the default signing key URL `https://login.microsoftonline.com/<tenant>/discovery/v2.0/keys`. |
| `ENTRA_ISSUER` | derived | Set it when your tokens carry another issuer, for example tokens issued by version 1 of the endpoint. The gateway compares the `iss` claim with this value. |
| `ENTRA_JWKS_URI` | derived | Override for the signing key URL. |
| `ENTRA_REQUIRED_SCOPES` | empty | Comma- or space-separated scopes a token must carry. |
| `ENTRA_GROUPS_CLAIM`, `ENTRA_ROLES_CLAIM` | `groups`, `roles` | The principal's groups are the values of both claims together. |
| `ENTRA_PRINCIPAL_CLAIMS` | `preferred_username,upn,email,oid,sub` | The first claim with a value becomes the principal id. Defined in `src/config/config.py`; [Configuration](CONFIGURATION.md) does not list it. |
| `ENTRA_JWT_PUBLIC_KEY`, `ENTRA_JWT_ALGORITHM` | empty, `RS256` | A fixed public key instead of the signing key URL. Also defined in code and not in [Configuration](CONFIGURATION.md). |
| `TOOL_ACCESS_POLICY`, `LOG_SEARCH_DATASET_POLICY`, `RAW_XQL_PRIVILEGED_GROUPS` | see [Configuration](CONFIGURATION.md) | Keys are the group or role values in the token. |
| `XSIAM_CREDENTIAL_BROKER_ENABLED`, `XSIAM_CREDENTIAL_PROFILES` | off, `{}` | Optional role-scoped XSIAM keys. |
| `LOG_SEARCH_DEFAULT_GROUPS` | empty | Leave it empty. |

### Trust boundaries

1. Client to edge: the network between the user and the TLS proxy. Entra
   protects the token. TLS protects it in transit.
2. Edge to gateway: plain HTTP on a private segment. Anything that can reach the
   gateway port can send requests to it, but every request still needs a valid
   token, so the edge is not an authentication point.
3. Gateway to Entra: the gateway fetches the signing keys from the key URL. This
   needs outbound access to `login.microsoftonline.com` (or your override), and
   that is the only call the gateway makes to Entra.
4. Gateway to XSIAM: the API key, in an environment variable injected at start.

The gateway trusts a token that has a valid signature, issuer, audience and
lifetime, and the required scopes. It trusts the token's group and role claims
for authorization. It never asks Entra whether the user is still active.

### What identity reaches the audit log

- `principal.id`: the first non-empty claim from `ENTRA_PRINCIPAL_CLAIMS`, in
  that order. If none has a value, the token's subject. The default order puts a
  readable name first. Entra access tokens do not always carry
  `preferred_username`, `upn` or `email`, so check what your tokens carry. The
  audit trail is only as readable as that claim.
- `principal.groups`: the values of the groups claim followed by the values of
  the roles claim, without duplicates. Entra puts group object ids, not names,
  in the `groups` claim by default. Policy keys must then be those ids. App
  roles carry readable names and are the easier choice.
- Not recorded: the token itself, its issuer, the tenant id, the application
  that obtained it.

### Limits

- No OAuth discovery, as above.
- The gateway code does not handle the group overage case. When a user belongs
  to more groups than Entra puts into a token, Entra leaves out the `groups`
  claim and points to a lookup. The gateway does not read that pointer, so the
  user arrives with no groups from that claim and tool policy denies the calls.
  It fails closed. Use app roles, or group filtering in the app registration, to
  avoid it.
- Group and role changes take effect on the next token, and a token stays valid
  until it expires. There is no revocation check.
- Policy lives in environment variables. Changing it needs a restart.
- Live validation against a non-production tenant is still open on the roadmap.

## B. Behind an AI gateway, with identity forwarding

An AI gateway such as Portkey or LiteLLM already sits in the enterprise AI
path. It authenticates the user, then calls the MCP gateway on the user's behalf
and signs a statement of who the user is. The MCP gateway checks the signature.
It does not see the user's Entra token.

```mermaid
flowchart LR
  subgraph Users["Users and agents"]
    Client["MCP client"]
  end
  subgraph Identity["Identity provider"]
    Entra["Entra ID"]
  end
  subgraph AIPlane["AI gateway, trusted to assert identity"]
    AIGW["AI gateway<br/>Portkey, LiteLLM or similar"]
    Sign["Signs identity headers<br/>with the shared secret"]
  end
  subgraph Service["Gateway service, one process"]
    MW["Identity middleware<br/>gateway mode<br/>signature, issuer, clock skew, nonce"]
    Policy["Tool, dataset and raw XQL policy"]
    Audit["Audit events"]
  end
  subgraph Tenant["Cortex XSIAM"]
    API["Public API"]
    Coll["HTTP log collector"]
  end

  Client -->|"sign in"| Entra
  Client -->|"HTTPS, user session"| AIGW
  AIGW --- Sign
  Sign -->|"HTTP, signed headers<br/>reachable only from here"| MW
  MW --> Policy -->|"API key"| API
  MW --> Audit --> Coll
```

### Settings

| Setting | Value or default | Notes |
| --- | --- | --- |
| `MCP_IDENTITY_AUTH_MODE` | `gateway`, or `entra_or_gateway` to accept direct Entra tokens as well | |
| `MCP_GATEWAY_SHARED_SECRET` | none | Required. Shared only by the AI gateway and this service. Inject it at start. Without it, every gateway request is rejected. |
| `MCP_GATEWAY_ALLOWED_ISSUERS` | empty | Comma-separated issuer names the service accepts, for example `portkey,litellm`. Empty accepts any issuer value that carries a valid signature. Set it. |
| `MCP_GATEWAY_MAX_CLOCK_SKEW_SECONDS` | `300` | Largest difference between the assertion's timestamp and the service's clock. |
| `MCP_GATEWAY_NONCE_CACHE_SIZE` | `10000` | Replay cache entries, in memory. Full means new assertions are rejected until entries expire. |
| `MCP_GATEWAY_PRINCIPAL_HEADER`, `MCP_GATEWAY_GROUPS_HEADER`, `MCP_GATEWAY_ROLES_HEADER`, `MCP_GATEWAY_ISSUER_HEADER`, `MCP_GATEWAY_TIMESTAMP_HEADER`, `MCP_GATEWAY_NONCE_HEADER`, `MCP_GATEWAY_SIGNATURE_HEADER` | `X-MCP-Gateway-Principal`, `-Groups`, `-Roles`, `-Issuer`, `-Timestamp`, `-Nonce`, `-Signature` | Header names. Defined in `src/config/config.py`; [Configuration](CONFIGURATION.md) does not list them. |
| Policy and broker settings | as in A | Keys are the group and role values the AI gateway sends. |

### The forwarding contract

Each request carries seven headers. The signature is the hex HMAC-SHA256, keyed
with `MCP_GATEWAY_SHARED_SECRET`, of these values joined by a newline in this
order: issuer, principal, groups, roles, timestamp, nonce. `groups` and `roles`
are signed exactly as sent, comma-separated. The timestamp is a Unix epoch in
whole seconds. The nonce must be new for every request.

```python
import hashlib
import hmac

def sign(secret: str, issuer: str, principal: str, groups: str, roles: str,
         timestamp: str, nonce: str) -> str:
    canonical = "\n".join([issuer, principal, groups, roles, timestamp, nonce])
    return hmac.new(secret.encode(), canonical.encode(), hashlib.sha256).hexdigest()
```

This is `gateway_signature` in `src/usecase/identity.py`. I have not verified
that Portkey or LiteLLM can produce such a signature on their own. Expect to
need a custom plugin, hook or a small signing proxy between the AI gateway and
the MCP gateway. Whatever signs holds the shared secret.

### Trust boundaries

1. Client to AI gateway: the AI gateway authenticates the user. The MCP gateway
   has no view of how.
2. AI gateway to MCP gateway: plain HTTP on a private segment. The shared secret
   is the only proof. **The MCP gateway must be reachable only from the AI
   gateway** ([Configuration](CONFIGURATION.md#incoming-identity)). A client that
   reaches it directly cannot forge a signature without the secret, but anyone
   who gets the secret can assert any principal and any groups, `Security`
   included.
3. MCP gateway to XSIAM: as in A.

The MCP gateway still applies its own tool, dataset, credential and audit
policy. The AI gateway does not replace it.

### What identity reaches the audit log

- `principal.id`: the value of the principal header, as the AI gateway wrote it.
- `principal.groups`: the groups header values followed by the roles header
  values.
- Not recorded: the issuer (checked, then dropped), the user's Entra token, or
  the AI gateway's own user id or request id. If you need to join the two logs,
  put a value the AI gateway also logs into the principal, such as the user's
  principal name.

### Limits

- The shared secret is one value for every user. Rotating it means changing both
  ends at once and restarting.
- The replay cache is in process and has a fixed size. An entry lives until the
  assertion's timestamp plus `MCP_GATEWAY_MAX_CLOCK_SKEW_SECONDS`, so at the
  defaults the cache holds 10,000 assertions for up to 300 seconds, about 33
  requests a second, before it rejects new ones. If every MCP request is signed,
  size `MCP_GATEWAY_NONCE_CACHE_SIZE` for your peak request rate times the skew.
  That figure is my reading of `_consume_gateway_nonce`, not a measurement.
- Group names that contain a comma cannot be sent: the header is split on
  commas.
- With several replicas an assertion can be replayed against another one
  ([Enterprise Deployment](ENTERPRISE_DEPLOYMENT.md#optional-ai-gateway-mode)).
- No OAuth discovery, as above. The AI gateway is what the client connects to,
  so its own discovery or auth flow applies to the client.
- Not tested against Portkey, LiteLLM or any other AI gateway.

## C. A small test group on static API keys

Before Entra is wired in, give each person in a small test group their own key.
The audit trail still names the person, because each key maps to a principal.

```mermaid
flowchart LR
  subgraph Users["Test group"]
    Client["MCP client with the person's key<br/>in the OS credential store"]
  end
  subgraph Edge["Edge you operate"]
    TLS["TLS proxy or internal load balancer"]
  end
  subgraph Service["Gateway service, one process"]
    MW["Identity middleware<br/>api_key mode<br/>SHA-256 of the whole token"]
    Reg["MCP_API_KEYS<br/>hashes, principal, groups"]
    Policy["Tool, dataset and raw XQL policy"]
    Audit["Audit events"]
  end
  subgraph Tenant["Cortex XSIAM"]
    API["Public API"]
  end

  Client -->|"HTTPS, Bearer xgw_id.secret"| TLS
  TLS -->|"HTTP"| MW
  MW --- Reg
  MW --> Policy -->|"API key"| API
  MW --> Audit
```

### Settings

| Setting | Value or default | Notes |
| --- | --- | --- |
| `MCP_IDENTITY_AUTH_MODE` | `api_key` | Accepts only static keys. Entra tokens and gateway headers are rejected. |
| `MCP_API_KEYS` | empty | JSON object of key id to entry. An empty registry rejects every caller. A malformed one stops the start. Inject it at start. |
| Policy settings | as in A | Keys are the `groups` in each registry entry. |

A key is `xgw_<key_id>.<secret>`. The key id is 3 to 64 characters of `a-z`,
`0-9` and hyphen. The secret is at least 32 URL-safe characters. The registry
holds the SHA-256 of the whole token, never the token. Each entry has `sha256`
and `principal`, and optionally `groups`, `expires` (`YYYY-MM-DD`, UTC),
`disabled`, `created` and `note`. Details are in
[Configuration](CONFIGURATION.md#static-client-api-keys).

Make a key, keep the token, and give the gateway only the hash:

```bash
KEY_ID=analyst-one
TOKEN="xgw_${KEY_ID}.$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
printf '%s' "$TOKEN" | shasum -a 256 | cut -d' ' -f1   # the registry's "sha256"
# Put $TOKEN in the person's credential store from this shell variable. Do not echo it.
unset TOKEN
```

### Trust boundaries

1. Client to edge: the token is a bearer secret with no second factor. TLS is
   the only protection in transit.
2. Edge to gateway: as in A, but here the edge does no authentication either.
3. The registry: anyone who can read the environment of the gateway process sees
   the hashes. A hash alone is not a credential.

### What identity reaches the audit log

- `principal.id`: the registry entry's `principal`.
- `principal.groups`: the registry entry's `groups`. The Entra claim settings do
  not change this.
- Not recorded: the key id. A rejected key is logged by key id in the gateway's
  ordinary log, and a wrong id and a wrong secret get the same `401`.

### Limits

- No second factor, and no rate limit on guesses beyond the 256-bit secret.
- Keys do not expire unless you set `expires`. Revoking one means editing the
  registry and restarting.
- A person's key holds the groups of that registry entry for as long as it is
  valid. Nothing checks it against a directory.
- No OAuth discovery. The client needs the token configured by hand.
- Use it for a test group. Move to A before widening access
  ([Configuration](CONFIGURATION.md#static-client-api-keys)).

## Choosing

- Use A when users can get an Entra token for the application and the client can
  send it.
- Use B when an AI gateway is already the control point for model traffic and
  can sign the contract, and you accept that it is trusted to say who the user
  is.
- Use C only for a short, small test group.

None of these removes the other controls: tool policy, dataset policy, raw XQL
privilege, the cost guard, role-scoped XSIAM keys and audit export all stay
configured in the gateway. The [Security Review Checklist](SECURITY_REVIEW_CHECKLIST.md)
covers them.
