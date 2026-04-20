# AGENTS.md

## Project Summary

`zeek-mcp-server` is a Python MCP server for operational diagnostics over Zeek JSON
logs and summary JSON files.

Its role is to expose LLM-friendly summaries, comparisons, and health views
from an existing Zeek deployment without modifying Zeek itself.

This repository intentionally does not include:

- Zeek-side plugins or policy scripts
- Full raw log export endpoints
- Historical archive search across rotated logs
- A full SIEM, alerting platform, or analytics warehouse

When making changes, prefer a practical operations-first mindset:

- Keep the server reliable and easy to deploy
- Favor streaming readers over loading whole log files into memory
- Prefer small, readable interfaces over framework-heavy abstractions
- Keep dependencies minimal unless they clearly simplify maintenance

## Repository Layout

- `src/zeek_mcp_server/__main__.py`: CLI entrypoint and transport flags
- `src/zeek_mcp_server/server.py`: FastMCP server construction
- `src/zeek_mcp_server/diagnostics.py`: log readers and aggregation logic
- `src/zeek_mcp_server/config.py`: environment and path configuration
- `tests/test_diagnostics.py`: diagnostics-layer unit tests
- `tests/test_mcp_server.py`: `stdio` and HTTP transport smoke tests
- `tests/fixtures/`: sample Zeek logs and summary data
- `scripts/deploy_remote.sh`: SSH/rsync deployment helper
- `scripts/install_systemd_service.sh`: install/update repo-managed systemd units
- `scripts/run_server.sh`: wrapper entrypoint used by systemd
- `deploy/systemd/`: systemd unit and environment templates

## Working Agreements

- Keep Zeek integration external; do not require Zeek-side code changes
- Preserve streaming JSON Lines processing for large logs
- Prefer fact-centered outputs over speculative interpretation in the server
- Keep tool responses structured and LLM-friendly
- Treat malformed JSON lines as skippable data-quality issues, not fatal errors
- If tool/resource/prompt behavior changes, update tests and `README.md`
- If deployment behavior changes, update `scripts/deploy_remote.sh` and the
  deployment section in `README.md`
- Keep non-interactive systemd installation realistic: fail fast on missing
  sudo prerequisites instead of hanging

## Coding Guidelines

- Follow modern Python with explicit type hints
- Prefer small helpers and clear dataclasses over deep abstraction
- Keep comments brief and high signal
- Avoid dependencies unless they materially improve maintainability
- Keep MCP-facing code thin; put aggregation behavior in testable service code
- Favor operational clarity over cleverness

## Validation

Run these commands before finishing a non-trivial change:

```bash
source .venv/bin/activate
python -m unittest discover -s tests -v
python -m compileall src/zeek_mcp_server tests
bash -n scripts/deploy_remote.sh
bash -n scripts/install_systemd_service.sh
python -m zeek_mcp_server --help
```

For transport or deployment changes, also use judgment about whether a manual
HTTP/stdio smoke check is warranted.

For documentation-only changes, use judgment about which commands are necessary.

## Automation and CI

There is no repository CI workflow committed at the moment.

If CI is added later, keep it aligned with the same local checks used here:

```bash
source .venv/bin/activate
python -m unittest discover -s tests -v
python -m compileall src/zeek_mcp_server tests
bash -n scripts/deploy_remote.sh
bash -n scripts/install_systemd_service.sh
python -m zeek_mcp_server --help
```

## Commit Messages

Write Git commit messages in English using a modern Conventional Commits style.

Preferred format:

```text
type(scope): short imperative summary
```

Examples:

```text
feat(server): add streamable-http transport options
fix(deploy): preserve empty service argument handling
test(mcp): cover HTTP transport smoke flow
docs(readme): reorganize setup and deployment guidance
chore(repo): add AGENTS.md and MIT license
```

Guidelines:

- Use English only
- Keep the subject concise and specific
- Use the imperative mood
- Do not end the subject with a period
- Prefer lowercase type names such as `feat`, `fix`, `docs`, `refactor`,
  `test`, and `chore`
- Add a scope when it improves readability

## Change Checklist

Before wrapping up, quickly confirm:

- The change still fits the repository's non-goals
- Large-log behavior remains streaming-friendly
- Tests cover the affected behavior when logic changed
- MCP-facing documentation stays accurate
- Deployment instructions stay in sync with the code
- The commit message follows the English Conventional Commits format

## Release and Deployment Notes

- Keep `README.md` accurate for both `stdio` and `streamable-http` usage
- Keep `scripts/deploy_remote.sh` aligned with the expected remote bootstrap
  flow
- Keep `scripts/install_systemd_service.sh` and `deploy/systemd/` aligned with
  the documented systemd setup flow
- Verify that transport defaults, environment variables, and public tools stay
  documented
- Before shipping deployment-related changes, ensure the deploy script still
  supports dry-run inspection, repo-managed systemd installation, and clear
  failure modes for non-interactive sudo
