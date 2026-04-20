#!/usr/bin/env bash

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
VENV_DIR="${ZEEK_MCP_VENV_DIR:-.venv}"
PYTHON_BIN="${PROJECT_ROOT}/${VENV_DIR}/bin/python"

if [[ ! -x "${PYTHON_BIN}" ]]; then
  echo "Python executable not found: ${PYTHON_BIN}" >&2
  echo "Create the virtualenv first or set ZEEK_MCP_VENV_DIR." >&2
  exit 1
fi

: "${ZEEK_MCP_TRANSPORT:=streamable-http}"
if [[ "${ZEEK_MCP_TRANSPORT}" == "streamable-http" ]]; then
  : "${ZEEK_MCP_HOST:=127.0.0.1}"
  : "${ZEEK_MCP_PORT:=8000}"
  : "${ZEEK_MCP_STREAMABLE_HTTP_PATH:=/mcp}"
fi

export ZEEK_MCP_TRANSPORT
export ZEEK_MCP_HOST
export ZEEK_MCP_PORT
export ZEEK_MCP_STREAMABLE_HTTP_PATH

exec "${PYTHON_BIN}" -m zeek_mcp_server "$@"
