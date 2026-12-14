# Connecting the gateway

This skill is only the procedure. Your client also needs the gateway connected as an MCP server. Nothing here holds an address or a key: they come from your own configuration. In the examples, `<gateway-host>`, `<approved-version>` and `/path/to/...` are placeholders, the address comes from `XSIAM_GATEWAY_MCP_URL` and the key from your operating system's credential store or `XSIAM_GATEWAY_MCP_TOKEN`.

## Two shapes

| Shape | What it is | Sign-in |
|---|---|---|
| Local (stdio) | Your client starts the gateway on your machine. A launcher script injects the XSIAM API key from your credential store | None to the gateway. Your groups come from `LOG_SEARCH_DEFAULT_GROUPS` |
| Hosted (streamable HTTP) | A team runs the gateway centrally, on a private network | `Authorization: Bearer` with your personal gateway key (or a token from your identity provider, where the operator set that up) |

The gateway offers no sign-in flow of its own, so a client cannot sign you in to it by itself.

## What you need from whoever runs the gateway

- Local: a checkout of the gateway, the launcher that reads the XSIAM API key from your credential store, and the group to use (one of `Tier1`, `SOC`, `Security` or `Admin`, or the operator's own names).
- Hosted: the gateway's address (it ends in the MCP path, `/api/v1/stream/mcp` unless the operator changed it), a personal gateway key, and which groups that key holds.

Keep every key in your operating system's credential store (Keychain, Windows SecretStore, a password manager's command line), never in a client's configuration file, and never paste it into a chat.

## Launchers

For a local gateway, the launcher is the script your operator gives you: it reads the XSIAM API key from your credential store and starts the gateway. Register it with the three settings below. `LOG_SEARCH_DEFAULT_GROUPS` is empty by default, which denies every call.

For a hosted gateway, register a launcher as a local stdio server too, so the key never sits in a configuration file. On macOS, `connect-gateway.sh`:

```sh
#!/bin/sh
set -eu
: "${XSIAM_GATEWAY_MCP_URL:?set XSIAM_GATEWAY_MCP_URL to the gateway address}"
key=$(security find-generic-password -a "$USER" -s xsiam-gateway-key -w)
export XSIAM_GATEWAY_AUTH="Bearer $key"
exec npx -y mcp-remote@<approved-version> "$XSIAM_GATEWAY_MCP_URL" --header 'Authorization:${XSIAM_GATEWAY_AUTH}'
```

Keep the header argument in single quotes: `mcp-remote` expands it from its own environment, so the key appears in no file, command line or process list. Pin the `mcp-remote` version your organisation has approved. The gateway's documentation has the Windows version of this launcher.

## Clients

### Claude Code

Local:

```bash
claude mcp add cortex-xsiam \
  -e MCP_TRANSPORT=stdio -e MCP_IDENTITY_AUTH_MODE=none -e LOG_SEARCH_DEFAULT_GROUPS=Tier1 \
  -- /path/to/run-gateway.sh
```

Hosted, with the launcher above:

```bash
claude mcp add cortex-xsiam -e XSIAM_GATEWAY_MCP_URL=https://<gateway-host>/api/v1/stream/mcp -- /path/to/connect-gateway.sh
```

Or, for a hosted gateway, install the optional connection plugin `cortex-xsiam-gateway-hosted` from the gateway repository's built marketplace. It asks for the address (HTTPS only: the key goes with every request) and the key when you enable it, and keeps the key in Claude Code's own credential store. The plugin's server has the same name as the one the commands above add, so use the plugin or those commands, not both.

Check with `/mcp`.

### Claude Desktop

Upload the skill's zip in Settings (code execution must be on). Desktop can start the same launchers from `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "cortex-xsiam": {
      "command": "/path/to/run-gateway.sh",
      "env": {
        "MCP_TRANSPORT": "stdio",
        "MCP_IDENTITY_AUTH_MODE": "none",
        "LOG_SEARCH_DEFAULT_GROUPS": "Tier1"
      }
    }
  }
}
```

Desktop apps start with a short `PATH`: give full paths. Using an uploaded skill with a local gateway this way has not been tested. Claude.ai in a browser cannot reach a gateway on a private network.

### OpenAI Codex

In `~/.codex/config.toml`, local:

```toml
[mcp_servers.cortex-xsiam]
command = "/path/to/run-gateway.sh"
env = { MCP_TRANSPORT = "stdio", MCP_IDENTITY_AUTH_MODE = "none", LOG_SEARCH_DEFAULT_GROUPS = "Tier1" }
```

Hosted: use the launcher as the `command`, with `XSIAM_GATEWAY_MCP_URL` in `env`. Or name the address directly and let Codex read the key from your environment:

```toml
[mcp_servers.cortex-xsiam]
url = "https://<gateway-host>/api/v1/stream/mcp"
bearer_token_env_var = "XSIAM_GATEWAY_MCP_TOKEN"
```

Restart Codex afterwards.

### Kiro

In `~/.kiro/settings/mcp.json` (or `.kiro/settings/mcp.json` in a workspace):

```json
{
  "mcpServers": {
    "cortex-xsiam": {
      "command": "/path/to/run-gateway.sh",
      "env": {
        "MCP_TRANSPORT": "stdio",
        "MCP_IDENTITY_AUTH_MODE": "none",
        "LOG_SEARCH_DEFAULT_GROUPS": "Tier1"
      }
    }
  }
}
```

For a hosted gateway, make the `command` the launcher above and put `XSIAM_GATEWAY_MCP_URL` in `env`.

### GitHub Copilot in VS Code

Open "Chat: Open Customizations", then MCP Servers, then Add Server. Choose a command and give the launcher for either shape, or choose HTTP for a hosted gateway and give the key when VS Code asks for it. Your organisation's Copilot policy may block custom MCP servers. Copilot on github.com is not supported: it runs in GitHub's cloud, cannot reach a private gateway, and nobody is there to approve a costly query or a response action.

## Check it worked

Ask your agent "what engagement is set?". It should call `get_engagement` and answer.

## Troubleshooting

- No tools listed: for a local gateway, `LOG_SEARCH_DEFAULT_GROUPS` is empty or names a group the policy does not know. For a hosted one, your key's groups grant nothing.
- A 401: the gateway key is wrong, expired or disabled, or was never issued.
- A timeout: the gateway's network is not reachable from where you are.
- Behind a proxy that inspects TLS, Node needs the proxy's root certificate in `NODE_EXTRA_CA_CERTS`.
- Run the launcher in a terminal first: it should connect and wait.
