# Contributing

Thank you for contributing to Cortex XSIAM MCP Gateway.

This is a security-sensitive project. Contributions should preserve least
privilege, explicit authorization, and auditable behavior.

## Development Setup

```bash
poetry env use python3.12
poetry install
poetry run pytest
```

Python 3.12 and 3.13 are supported. Python 3.14 is not currently supported.

## Before Opening A Pull Request

Run:

```bash
poetry run pytest
poetry run ruff check src tests
```

`mypy src` is encouraged for typed changes but is not yet a required gate
because the fork still carries inherited typing debt.

## Client Data Guard

This is a public repository, so client and tenant data must never reach it.
Install the hooks once per clone:

```bash
pre-commit install
```

They run `scripts/check_client_data.py` on staged changes, on the commit
message, and on the commits being pushed.

- Maintainers keep a private denylist outside the repository, at
  `~/.config/cortex-xsiam-mcp-gateway/client-denylist.txt` (or the path in
  `CLIENT_DATA_DENYLIST`): one Python regex per line, `#` for comments, matched
  case-insensitively (use `(?-i:...)` for a case-sensitive part). A missing or
  empty denylist fails the check. Never commit it or quote it in an issue.
- The script also blocks office, PDF, mail and packet-capture files and
  real-looking Cortex XSIAM API hosts. Use placeholders such as
  `api-your-tenant`.
- Outside contributors hold no client data and can set `CLIENT_DATA_CHECK=off`.
  The check prints a warning and is skipped.
- For a branch built somewhere else (a cloud session, another machine), run
  `python3 scripts/check_client_data.py --range origin/main..HEAD` before
  pushing. `--range` checks every commit in the range (its message and the
  full content of each file it touches), so text added and later removed is
  still caught. `--all` scans every tracked file.
- The pre-commit pre-push hook checks the first ref of a push. To check every
  ref (`git push --all`, tags, a branch you are not on), install the native
  hook instead of, or as well: `cp scripts/git-hooks/pre-push
  "$(git rev-parse --git-common-dir)/hooks/pre-push"`.
- A path that matches the denylist is shown as a hash, not as text.
- A push with nothing new to send passes the pre-push check; git gives the hook no refs then.
- Branches created before the pre-push hook existed need `dev` merged in before
  you commit on them. Otherwise the commit and push checks run against a base
  that lacks the hook's fixes and can fail on commits that are not yours. Run
  `git merge origin/dev` first, then commit.

## Contribution Rules

- Do not commit secrets, `.env` files, logs containing query results, or tenant
  identifiers. Keep API keys out of `.env`, see
  [Secrets And API Keys](docs/SECRETS.md).
- Preserve the upstream Palo Alto Networks license and notices.
- Add tests for policy, auth, query translation, or API behavior changes.
- Fail closed on authorization uncertainty.
- Prefer structured parameters over free-form string parsing.
- Keep raw XQL capabilities behind explicit authorization.
- Document new tools, config variables, and security assumptions.

## Commit Style

Use concise, imperative commit messages:

```text
Add dataset policy enforcement for log search
```

## Pull Request Checklist

- [ ] Tests added or updated.
- [ ] Security impact considered.
- [ ] Documentation updated.
- [ ] No secrets or tenant-specific data committed.
- [ ] License impact considered.
- [ ] Backward compatibility noted.

## Licensing Of Contributions

By contributing, you agree that your contributions are provided under Apache
License 2.0 where legally separable from the upstream Palo Alto Networks
licensed code, and that the combined repository remains subject to the upstream
license requirements described in [NOTICE](NOTICE.md).
