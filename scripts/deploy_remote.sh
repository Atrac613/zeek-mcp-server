#!/usr/bin/env bash

set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  scripts/deploy_remote.sh --host user@example.com --target-dir /opt/zeek-mcp-server [options]

Required:
  --host HOST             Remote SSH target in ssh-compatible form.
  --target-dir DIR        Remote deployment directory.

Options:
  --ssh-port PORT         SSH port. Default: 22
  --remote-python BIN     Remote Python interpreter. Default: python3
  --venv-dir DIR          Remote virtualenv directory relative to target-dir. Default: .venv
  --service NAME          Optional systemd service name to restart after deployment.
  --install-systemd       Install or update the systemd unit from this repo and enable it.
  --env-file PATH         Override the remote EnvironmentFile path
  --upgrade-build-tools   Upgrade pip/setuptools before install. Disabled by default.
  --dry-run               Print actions without mutating the remote host.
  -h, --help              Show this help.

Examples:
  scripts/deploy_remote.sh \
    --host ubuntu@example.com \
    --target-dir /opt/zeek-mcp-server \
    --install-systemd \
    --service zeek-mcp-server
EOF
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

HOST=""
TARGET_DIR=""
SSH_PORT="22"
REMOTE_PYTHON="python3"
VENV_DIR=".venv"
SERVICE_NAME=""
INSTALL_SYSTEMD="0"
ENV_FILE=""
UPGRADE_BUILD_TOOLS="0"
DRY_RUN="0"
NO_SERVICE_SENTINEL="__ZEEK_MCP_NO_SERVICE__"
NO_VALUE_SENTINEL="__ZEEK_MCP_NO_VALUE__"
DEFAULT_SERVICE_NAME="zeek-mcp-server"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host)
      HOST="${2:-}"
      shift 2
      ;;
    --target-dir)
      TARGET_DIR="${2:-}"
      shift 2
      ;;
    --ssh-port)
      SSH_PORT="${2:-}"
      shift 2
      ;;
    --remote-python)
      REMOTE_PYTHON="${2:-}"
      shift 2
      ;;
    --venv-dir)
      VENV_DIR="${2:-}"
      shift 2
      ;;
    --service)
      SERVICE_NAME="${2:-}"
      shift 2
      ;;
    --install-systemd)
      INSTALL_SYSTEMD="1"
      shift
      ;;
    --env-file)
      ENV_FILE="${2:-}"
      shift 2
      ;;
    --upgrade-build-tools)
      UPGRADE_BUILD_TOOLS="1"
      shift
      ;;
    --dry-run)
      DRY_RUN="1"
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "Unknown argument: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ -z "${HOST}" ]]; then
  echo "--host is required" >&2
  usage >&2
  exit 1
fi

if [[ -z "${TARGET_DIR}" ]]; then
  echo "--target-dir is required" >&2
  usage >&2
  exit 1
fi

if [[ "${INSTALL_SYSTEMD}" == "1" && -z "${SERVICE_NAME}" ]]; then
  SERVICE_NAME="${DEFAULT_SERVICE_NAME}"
fi

for required_cmd in ssh rsync; do
  if ! command -v "${required_cmd}" >/dev/null 2>&1; then
    echo "Missing required local command: ${required_cmd}" >&2
    exit 1
  fi
done

SSH_CMD=(ssh -p "${SSH_PORT}")
RSYNC_SSH_CMD="ssh -p ${SSH_PORT}"

echo "Deploy target: ${HOST}:${TARGET_DIR}"
echo "Project root: ${PROJECT_ROOT}"
echo "Remote Python: ${REMOTE_PYTHON}"
echo "Remote venv: ${VENV_DIR}"
if [[ -n "${SERVICE_NAME}" ]]; then
  echo "Service restart: ${SERVICE_NAME} (system)"
fi
if [[ "${INSTALL_SYSTEMD}" == "1" ]]; then
  echo "Systemd install: enabled"
fi
if [[ -n "${ENV_FILE}" ]]; then
  echo "Service env file: ${ENV_FILE}"
fi
if [[ "${UPGRADE_BUILD_TOOLS}" == "1" ]]; then
  echo "Build tool upgrade: enabled"
fi

if [[ "${DRY_RUN}" == "1" ]]; then
  echo "Dry run enabled. No remote changes will be made."
else
  "${SSH_CMD[@]}" "${HOST}" "mkdir -p '${TARGET_DIR}'"
fi

RSYNC_ARGS=(
  -az
  --delete
  --exclude
  ".git/"
  --exclude
  ".venv/"
  --exclude
  "__pycache__/"
  --exclude
  "*.pyc"
  --exclude
  ".pytest_cache/"
  --exclude
  ".mypy_cache/"
  --exclude
  ".ruff_cache/"
  --exclude
  ".DS_Store"
)

if [[ "${DRY_RUN}" == "1" ]]; then
  RSYNC_ARGS+=(--dry-run)
fi

rsync "${RSYNC_ARGS[@]}" -e "${RSYNC_SSH_CMD}" "${PROJECT_ROOT}/" "${HOST}:${TARGET_DIR}/"

if [[ "${DRY_RUN}" == "1" ]]; then
  echo "Skipping remote bootstrap and restart because --dry-run was requested."
  exit 0
fi

"${SSH_CMD[@]}" "${HOST}" bash -s -- "${TARGET_DIR}" "${REMOTE_PYTHON}" "${VENV_DIR}" "${SERVICE_NAME:-$NO_SERVICE_SENTINEL}" "${INSTALL_SYSTEMD}" "${ENV_FILE:-$NO_VALUE_SENTINEL}" "${UPGRADE_BUILD_TOOLS}" <<'EOF'
set -euo pipefail

target_dir="$1"
remote_python="$2"
venv_dir="$3"
service_name="$4"
install_systemd="$5"
env_file="$6"
upgrade_build_tools="$7"

if [[ "${service_name}" == "__ZEEK_MCP_NO_SERVICE__" ]]; then
  service_name=""
fi

if [[ "${env_file}" == "__ZEEK_MCP_NO_VALUE__" ]]; then
  env_file=""
fi

cd "${target_dir}"

if ! command -v "${remote_python}" >/dev/null 2>&1; then
  echo "Remote Python interpreter not found: ${remote_python}" >&2
  exit 1
fi

if [[ ! -d "${venv_dir}" ]]; then
  "${remote_python}" -m venv "${venv_dir}"
fi

if [[ "${upgrade_build_tools}" == "1" ]]; then
  "${venv_dir}/bin/python" -m pip install --upgrade pip setuptools
elif ! "${venv_dir}/bin/python" -c "import setuptools" >/dev/null 2>&1; then
  "${venv_dir}/bin/pip" install "setuptools>=69"
fi
"${venv_dir}/bin/pip" install --no-build-isolation -e "${target_dir}"
"${venv_dir}/bin/python" -m zeek_mcp_server --help >/dev/null

if [[ "${install_systemd}" == "1" ]]; then
  install_args=(
    "${target_dir}/scripts/install_systemd_service.sh"
    --service "${service_name}"
    --target-dir "${target_dir}"
    --venv-dir "${venv_dir}"
  )
  if [[ -n "${env_file}" ]]; then
    install_args+=(--env-file "${env_file}")
  fi
  "${install_args[@]}"
elif [[ -n "${service_name}" ]]; then
  sudo systemctl restart "${service_name}"
  sudo systemctl status "${service_name}" --no-pager
fi
EOF

echo "Remote deployment completed successfully."
