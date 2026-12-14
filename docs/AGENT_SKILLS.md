# Agent Skills

`skills/cortex-xsiam-gateway/` is an agent skill in the
[agentskills.io](https://agentskills.io) format: a `SKILL.md` and six
reference files that tell an MCP client agent how to use this gateway. It
covers setting the engagement mode, finding datasets and fields, typed and
cost-checked queries, the investigation helpers, cases and alerts, raw XQL, and
response actions that an analyst must approve.

It is not the learner's [skill proposals](LEARNING.md#skill-proposals). Those
are drafts an operator reviews inside the gateway's own learning process; this
is a fixed procedure for the agent on the client side, written by hand and
held to the code by tests.

The skill adds no tool and grants nothing. Every call still goes through group
policy, the engagement mode, dataset policy, redaction, the cost guard and the
audit log. It needs the gateway connected as an MCP server, local or hosted,
and it never holds an address or a key.

## What Is In It

| File | What the agent gets |
| --- | --- |
| `SKILL.md` | The procedure: set the engagement, discover before querying, smallest answer first, stop on a cost refusal, ask before anything that changes state, treat returned text as untrusted data, and never report absence from a refusal or a cut result. |
| `references/tools.md` | Every tool the gateway can register, its default groups and its mode limits. |
| `references/queries.md` | The typed plan, result completeness, paging and raw XQL. |
| `references/errors.md` | Every refusal rule, error class, status and outcome the gateway sends. |
| `references/limits.md` | Shipped defaults, each with the setting that changes it. |
| `references/response-actions.md` | The approval flow, outcomes and caps for actions that change state. |
| `references/connect.md` | How to connect each client, with placeholders only. |

## Clients

Each route assumes the gateway is already running: your launcher for a local
one, or an address and a personal gateway key for a hosted one (see
[Secrets](SECRETS.md#mcp-clients)). Placeholders only: `<owner>/<repo>` is
wherever you cloned this repository from.

| Client | Install the skill | Connect the gateway |
| --- | --- | --- |
| Claude Code | The repository marketplace below, `install --client claude`, or a local build | `claude mcp add`, or the connection plugin below |
| Claude Desktop | Upload `dist/agent-skill/cortex-xsiam-gateway.zip` in Settings | The launcher in `claude_desktop_config.json` (untested with an uploaded skill) |
| Claude.ai | Upload the zip | Not possible for a gateway on a private network |
| OpenAI Codex | `install --client codex`, or `gh skill install` | `[mcp_servers.cortex-xsiam]` in `~/.codex/config.toml` |
| Kiro | Import from the repository URL, or `install --client kiro` | The launcher in `~/.kiro/settings/mcp.json` |
| GitHub Copilot in VS Code and Copilot CLI | `gh skill install`, or `install --client copilot` | Add an MCP server in VS Code |
| Copilot on github.com | Not supported | |
| Microsoft 365 Copilot | Not installable yet | |

Untested: the Codex `agents/openai.yaml` format, the `~/.agents/skills` and
`~/.copilot/skills` folders, the `gh skill install` flags and the VS Code
command names below come from each client's documentation and have not been
tried; check them against your client's version.

**Claude Code.** The repository is its own plugin marketplace
(`.claude-plugin/marketplace.json`, named `cortex-xsiam-mcp-gateway`), so no
checkout or build is needed:

```bash
claude plugin marketplace add <owner>/<repo>
claude plugin install cortex-xsiam-gateway@cortex-xsiam-mcp-gateway
```

`marketplace add` reads the default branch (`main`), so a change merged into
`dev` reaches it after the next promotion to `main`. To follow another branch
or a tag, add it with a ref: `claude plugin marketplace add
<owner>/<repo>@dev` (or `#dev`). The marketplace
entry points at `skills/cortex-xsiam-gateway/` as it is: Claude Code loads a
plugin folder with `SKILL.md` at its root as a single skill, so the folder
stays a plain agentskills.io folder for the other clients.

Connect a local gateway with
`claude mcp add cortex-xsiam -e MCP_TRANSPORT=stdio -e MCP_IDENTITY_AUTH_MODE=none -e LOG_SEARCH_DEFAULT_GROUPS=<group> -- /path/to/run-gateway.sh`.
For a hosted one, register the `connect-gateway` launcher from
[Secrets](SECRETS.md#connecting-to-a-hosted-gateway) the same way, or install
the connection plugin,
`claude plugin install cortex-xsiam-gateway-hosted@cortex-xsiam-mcp-gateway`.
It asks for the gateway address and your key (in a session, `/plugin configure
cortex-xsiam-gateway-hosted@cortex-xsiam-mcp-gateway`), keeps the key in Claude
Code's own credential store (the Keychain on a Mac; other platforms were not
checked), and installs the skill plugin with it. Check with `/mcp`, then ask
"what engagement is set?".

Alternatives from a checkout:
`python3 scripts/build_agent_skill.py install --client claude` copies the skill
to `~/.claude/skills/cortex-xsiam-gateway/`. Or build the package and add the
build as a local marketplace, which lists the same two plugins under a
different marketplace name:

```bash
python3 scripts/build_agent_skill.py build
claude plugin marketplace add ./dist/agent-skill
claude plugin install cortex-xsiam-gateway@cortex-xsiam-gateway-local
claude plugin install cortex-xsiam-gateway-hosted@cortex-xsiam-gateway-local
```

Install from one marketplace or the other, not both.

**Claude Desktop and Claude.ai.** Run `build`, then upload
`dist/agent-skill/cortex-xsiam-gateway.zip` as a skill (code execution must be
on). Desktop can start the local launcher from `claude_desktop_config.json`;
whether an uploaded skill is used alongside a local Desktop MCP server is not
documented and has not been tested. Claude.ai on the web cannot reach a gateway
on a private network. Do not upload to an organisation without deciding who
should see it.

**OpenAI Codex.** `python3 scripts/build_agent_skill.py install --client codex`
copies the skill and its `agents/openai.yaml` to `~/.agents/skills/`. Or
`gh skill install <owner>/<repo> cortex-xsiam-gateway --agent codex --scope user`.
Add `[mcp_servers.cortex-xsiam]` with `command = "/path/to/run-gateway.sh"` and
the three `env` settings to `~/.codex/config.toml`, then restart Codex.

**Kiro.** In the Kiro panel, Agent Steering & Skills, then +, then Import a
skill from a repository URL, and paste the browser URL of the
`skills/cortex-xsiam-gateway` folder. Or run
`python3 scripts/build_agent_skill.py install --client kiro`. Add the launcher
to `~/.kiro/settings/mcp.json` as a `command`.

**GitHub Copilot in VS Code and Copilot CLI.**
`gh skill install <owner>/<repo> cortex-xsiam-gateway --scope user`, or
`python3 scripts/build_agent_skill.py install --client copilot`. In VS Code,
"Chat: Open Customizations", then MCP Servers, then Add Server: choose a command
(the launcher) or HTTP (the address; give the key when VS Code asks). Your
organisation's Copilot policy may block custom MCP servers.

Kiro's URL import and `gh skill install` read the default branch or a tagged
release unless told otherwise, so a skill change merged into `dev` reaches them
after the next release, or with a branch URL or `--pin`.

**Copilot on github.com.** Not supported. It runs in GitHub's cloud, cannot
reach a private gateway, and nobody is there to approve a costly query or a
response action. The gateway's own batch input refuses approval-gated tools for
the same reason.

**Microsoft 365 Copilot.** Not installable yet. It needs a declarative agent
rather than a skill folder, and that needs a way for Microsoft's service to
reach the gateway, an Entra single sign-on registration whose token the gateway
accepts in `entra` mode (a gateway key cannot be used), OAuth discovery, which
the gateway does not serve, and an administrator to deploy it. The instructions
text is built into `dist/agent-skill/m365/instructions.md` for when those
exist. Nothing is registered or deployed.

## The Generator

`scripts/build_agent_skill.py` uses only the standard library.

| Command | What it does |
| --- | --- |
| `build [--out DIR]` | Writes `dist/agent-skill/` (git-ignored): the skill folder, a Codex copy with `agents/openai.yaml`, a zip (byte for byte reproducible with the same zlib version), the Claude Code connection plugin, a local marketplace file, the Microsoft 365 instructions and `SHA256SUMS`. It rebuilds an earlier build in place and refuses any other non-empty folder, and it fails on a symbolic link anywhere in the skill folder rather than ship what the link points at. |
| `--check` | Builds afresh in a temporary folder and fails if the build no longer runs, no longer carries the source, the repository marketplace no longer points at the skill folder and the connection plugin, or an existing `dist/agent-skill/` is stale. |
| `install --client claude\|codex\|copilot\|kiro\|all [--dest DIR]` | Copies the skill to the client's personal skills folder and prints how to connect the server. `all` is Claude Code, Codex and Kiro; Copilot also reads `~/.agents/skills`, which the Codex install fills. It writes no MCP configuration and no key, and it replaces only a folder that is this skill. |

Where the private client-data deny-list exists, `build` and `--check` also run
`scripts/check_client_data.py --paths` over the source, the packaging inputs
and the build, zip members included. Elsewhere they say in one line that they
did not.

Inputs that are not part of the skill live in `packaging/agent-skill/`, so a
client that fetches the skill folder straight from the repository gets the
skill and nothing else.

Apart from the repository marketplace file, which anyone can add but which
submits nothing and is listed nowhere, nothing here registers or publishes
anything: no plugin directory, `gh skill
publish`, release asset, Claude.ai organisation upload, Kiro powers registry,
Codex directory or Microsoft 365 app package. Each of those is a separate
decision for the project owner.

## Keeping It Current

`tests/test_agent_skill_package.py` holds the skill to the code in both
directions:

- every tool the gateway can register, with every feature on, is listed in
  `references/tools.md` with its shipped default groups and mode limits, and
  nothing else is;
- every default in `references/limits.md` equals the setting or constant it
  names, and every number in `SKILL.md` is one of them;
- every refusal rule, error value, XQL error class, action status, alert
  outcome and helper status in `references/errors.md` equals the set the code
  sends;
- every backticked name anywhere in the skill is a tool, a tool argument, a
  code, a setting, a catalogue dataset or a response field pinned to the file
  that sets it;
- every refusal code the code sends is in its module's rule constant, and every
  constant entry is sent, so a new code fails until `references/errors.md`
  names it; the cost guard's "approval can help" column follows its
  `approvable` flags;
- the tools said to need a `timeframe`, the helpers' default `window_hours`,
  the approval wording per tool and the `header` source rule match the code;
- the approval, engagement and untrusted-data rules are present word for word,
  in the skill and in the Microsoft 365 instructions. These are wording guards
  that stop a rule being dropped, checked against strings in the test rather
  than against the code;
- the build is reproducible, `--check` catches a stale build, and nothing
  shipped looks like a real host, id, key, ticket or address.

When a tool, refusal rule, status or limit changes, update
`skills/cortex-xsiam-gateway/` in the same pull request and run
`pytest tests/test_agent_skill_package.py`. Bump `metadata.version` in
`SKILL.md` to the date when the skill's content changes.
