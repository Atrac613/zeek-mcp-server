# zeek-mcp-server

[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

`zeek-mcp-server` is a Python MCP server for operational diagnostics over Zeek JSON
logs and summary JSON files.

It is designed to sit beside an existing Zeek deployment and expose
LLM-friendly summaries, comparisons, and health views without modifying Zeek
itself.

## Status

This repository is usable today as a practical diagnostics-oriented MCP server.

What it is:

- An external MCP server for Zeek operational data
- Focused on summaries, comparisons, and fact-centered diagnostics
- Streaming JSON Lines readers for large `conn.log`, `dns.log`, `weird.log`,
  and `notice.log` files
- Usable over `stdio` for local integration and `streamable-http` for remote
  access

What it is not:

- A Zeek plugin or Zeek package
- A raw log export API for returning full files
- A SIEM replacement or long-term historical warehouse
- A rotated-log search engine across archived directories

## Highlights

- `get_conn_overview` for recent connection summaries and abnormal-state ratios
- `get_dns_health` with PTR + NXDOMAIN exclusion in
  `adjusted_failed_like_ratio`
- `get_weird_events` and `get_notice_events` for anomaly/event aggregation
- `compare_recent_windows` for current-vs-previous window deltas
- `get_capture_health` for lightweight capture quality checks
- `explain_network_slowdown_context` for higher-level slowdown diagnostics
- MCP resources for latest summary, config, and server/file health
- MCP prompt template for recent network issue diagnosis
- HTTP-friendly deployment path with a remote deploy script

## Getting Started

Create a virtual environment and install the package locally:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip setuptools wheel
pip install -e .
```

Then import or run the server via the installed entrypoint:

```bash
zeek-mcp-server --help
```

Or:

```bash
python -m zeek_mcp_server --help
```

## Configuration

The server is configured primarily through environment variables.

Log and summary paths:

- `ZEEK_MCP_SPOOL_DIR`
- `ZEEK_MCP_SUMMARY_PATH`
- `ZEEK_MCP_CONN_LOG_PATH`
- `ZEEK_MCP_DNS_LOG_PATH`
- `ZEEK_MCP_WEIRD_LOG_PATH`
- `ZEEK_MCP_NOTICE_LOG_PATH`
- `ZEEK_MCP_CAPTURE_LOSS_LOG_PATH`
- `ZEEK_MCP_STATS_LOG_PATH`

Behavior defaults:

- `ZEEK_MCP_DEFAULT_MINUTES`
- `ZEEK_MCP_DEFAULT_TOP_N`
- `ZEEK_MCP_NOW_TS`

Transport and HTTP settings:

- `ZEEK_MCP_TRANSPORT`
- `ZEEK_MCP_HOST`
- `ZEEK_MCP_PORT`
- `ZEEK_MCP_STREAMABLE_HTTP_PATH`
- `ZEEK_MCP_STATELESS_HTTP`
- `ZEEK_MCP_LOG_LEVEL`
- `ZEEK_MCP_MOUNT_PATH`
- `ZEEK_MCP_SSE_PATH`
- `ZEEK_MCP_MESSAGE_PATH`

`ZEEK_MCP_NOW_TS` is intended for reproducible testing and fixture-based
verification. In normal operation it should be left unset.

Published examples in this repository use generic operational paths such as
`/var/log/zeek/current` and `/var/lib/zeek-mcp/latest-summary.json`. Replace
them with the actual locations used by your environment.

## Quick Start

### Local `stdio`

```bash
source .venv/bin/activate
python -m zeek_mcp_server --transport stdio
```

### Remote `streamable-http`

```bash
source .venv/bin/activate
python -m zeek_mcp_server \
  --transport streamable-http \
  --host 0.0.0.0 \
  --port 8000 \
  --streamable-http-path /mcp
```

### Fixture-Based Local Reproduction

```bash
source .venv/bin/activate
ZEEK_MCP_SPOOL_DIR=$PWD/tests/fixtures/zeek_spool \
ZEEK_MCP_SUMMARY_PATH=$PWD/tests/fixtures/zeek_summary/latest.json \
ZEEK_MCP_NOW_TS=1700000000 \
python -m zeek_mcp_server \
  --transport streamable-http \
  --host 127.0.0.1 \
  --port 8000
```

## Codex / MCP Client Examples

### `stdio` configuration

```json
{
  "mcpServers": {
    "zeek-mcp-server": {
      "command": "/absolute/path/to/.venv/bin/python",
      "args": ["-m", "zeek_mcp_server"],
      "env": {
        "ZEEK_MCP_SPOOL_DIR": "/var/log/zeek/current",
        "ZEEK_MCP_SUMMARY_PATH": "/var/lib/zeek-mcp/latest-summary.json"
      }
    }
  }
}
```

### `streamable-http` endpoint

```text
http://your-server.example.com:8000/mcp
```

For local testing:

```text
http://127.0.0.1:8000/mcp
```

## Public Surface

The primary public surface is the MCP server itself.

### Tools

- `get_latest_summary`: return the current summary JSON object
- `get_conn_overview`: summarize recent `conn.log` activity
- `get_dns_health`: summarize recent `dns.log` activity
- `get_weird_events`: summarize recent `weird.log` activity
- `get_notice_events`: summarize recent `notice.log` activity
- `compare_recent_windows`: compare the current and previous time windows
- `get_capture_health`: summarize `capture_loss.log` and `stats.log`
- `explain_network_slowdown_context`: build a fact-centered slowdown summary

### Resources

- `zeek://latest-summary`
- `zeek://config`
- `zeek://health`

### Prompts

- `diagnose_recent_network_issue(question, lookback_minutes=30)`

## Repository Layout

- `src/zeek_mcp_server/__main__.py`: CLI entrypoint and transport argument parsing
- `src/zeek_mcp_server/server.py`: MCP server construction and tool/resource/prompt
  registration
- `src/zeek_mcp_server/diagnostics.py`: streaming log readers and aggregation logic
- `src/zeek_mcp_server/config.py`: environment-driven server configuration
- `tests/test_diagnostics.py`: unit tests for aggregation logic
- `tests/test_mcp_server.py`: `stdio` and HTTP transport smoke tests
- `tests/fixtures/`: sample Zeek JSON Lines and summary fixtures
- `scripts/deploy_remote.sh`: remote deployment helper for SSH/rsync-based
  deployment
- `scripts/install_systemd_service.sh`: install or update a systemd unit from
  the repository templates
- `scripts/run_server.sh`: wrapper used by systemd to launch the installed venv
- `deploy/systemd/`: systemd unit and environment file templates

## Development

Run the test suite:

```bash
source .venv/bin/activate
python -m unittest discover -s tests -v
```

Check import-time compilation:

```bash
source .venv/bin/activate
python -m compileall src/zeek_mcp_server tests
```

Check the deploy script syntax:

```bash
bash -n scripts/deploy_remote.sh
bash -n scripts/install_systemd_service.sh
```

Check the CLI surface:

```bash
source .venv/bin/activate
python -m zeek_mcp_server --help
```

For documentation-only changes, use judgment about which commands are necessary.

## Remote Deployment

[`scripts/deploy_remote.sh`](scripts/deploy_remote.sh) syncs the repository to a
remote host with `rsync`, creates a virtualenv when needed, installs the server
in editable mode, runs a basic CLI verification step, and can install or update
the systemd unit from this repository before enabling and restarting it.

Example:

```bash
scripts/deploy_remote.sh \
  --host ubuntu@example.com \
  --target-dir /opt/zeek-mcp-server \
  --install-systemd \
  --service zeek-mcp-server
```

Dry-run example:

```bash
scripts/deploy_remote.sh \
  --host ubuntu@example.com \
  --target-dir /opt/zeek-mcp-server \
  --dry-run
```

If you explicitly want to refresh build tooling on the remote host during
deploy, add:

```bash
scripts/deploy_remote.sh \
  --host ubuntu@example.com \
  --target-dir /opt/zeek-mcp-server \
  --upgrade-build-tools
```

The deployment installs these assets from the repo:

- `deploy/systemd/zeek-mcp-server.service.template`
- `deploy/systemd/zeek-mcp-server.env.example`

If the environment file does not already exist, it is created automatically.
By default the target paths are:

- system service env: `/etc/zeek-mcp-server/zeek-mcp-server.env`

You can also register systemd directly on a host where the repo is already
present:

```bash
scripts/install_systemd_service.sh \
  --service zeek-mcp-server \
  --target-dir /opt/zeek-mcp-server
```

For a system service, the installer sets `User=` to the non-root SSH user that
invokes the installer.

`scripts/install_systemd_service.sh --dry-run` prints the rendered unit and
target paths without modifying the host.

Before restarting the unit, the installer checks that the configured service
account can execute the synced venv and read any Zeek files that already exist.
Missing Zeek files are warned about and do not block installation.

The generated unit ultimately launches this repo-managed wrapper:

```bash
/opt/zeek-mcp-server/scripts/run_server.sh
```

That wrapper defaults to `streamable-http` on `127.0.0.1:8000/mcp` when the env
file does not override transport settings. To expose the server beyond
localhost, set `ZEEK_MCP_HOST=0.0.0.0` only behind a firewall or reverse proxy.

Operational notes:

- system service installation requires root or passwordless `sudo` because the
  installer is designed for non-interactive execution
- root is not allowed as the systemd `User=` account; run remote deploys with a
  non-root SSH user and let the scripts use `sudo` only for systemd writes
- remote deploy no longer forces a `pip`/`setuptools` upgrade on every run;
  use `--upgrade-build-tools` only when you intentionally want that refresh

## Known Limitations

- The server reads current spool files directly and does not search rotated
  historical logs
- It is optimized for summaries, not full raw-log retrieval
- `conn` abnormal-state detection is intentionally heuristic
- `capture_loss.log` and `stats.log` analysis is lightweight
- The implementation is practical rather than exhaustive for every Zeek log
  shape

## Validation Notes

The repository includes:

- Unit tests for the diagnostics layer
- MCP smoke tests for `stdio`
- MCP smoke tests for `streamable-http`
- Shell-parse validation for deployment and systemd scripts
- Fixture-based verification paths for reproducible local checks

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).
