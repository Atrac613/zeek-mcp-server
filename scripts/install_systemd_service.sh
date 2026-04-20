#!/usr/bin/env bash

set -euo pipefail

usage() {
  cat <<'EOF'
Usage:
  scripts/install_systemd_service.sh [options]

Options:
  --service NAME          Service name. Default: zeek-mcp-server
  --target-dir DIR        Deployment directory. Default: repository root
  --venv-dir DIR          Virtualenv directory relative to target-dir. Default: .venv
  --env-file PATH         Override the EnvironmentFile path
  --description TEXT      systemd Description value
  --dry-run               Render and print actions without mutating systemd.
  -h, --help              Show this help.

Notes:
  - The environment file is created from deploy/systemd/zeek-mcp-server.env.example
    only when it does not already exist.
  - Existing Zeek paths that already exist are checked for read access by the
    SSH user before the systemd restart.
EOF
}

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
TEMPLATE_PATH="${PROJECT_ROOT}/deploy/systemd/zeek-mcp-server.service.template"
ENV_TEMPLATE_PATH="${PROJECT_ROOT}/deploy/systemd/zeek-mcp-server.env.example"

SERVICE_NAME="zeek-mcp-server"
TARGET_DIR="${PROJECT_ROOT}"
VENV_DIR=".venv"
ENV_FILE=""
DESCRIPTION="Zeek Network Diagnostics MCP Server"
DRY_RUN="0"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --service)
      SERVICE_NAME="${2:-}"
      shift 2
      ;;
    --target-dir)
      TARGET_DIR="${2:-}"
      shift 2
      ;;
    --venv-dir)
      VENV_DIR="${2:-}"
      shift 2
      ;;
    --env-file)
      ENV_FILE="${2:-}"
      shift 2
      ;;
    --description)
      DESCRIPTION="${2:-}"
      shift 2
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

if [[ ! -f "${TEMPLATE_PATH}" ]]; then
  echo "Missing service template: ${TEMPLATE_PATH}" >&2
  exit 1
fi

if [[ ! -f "${ENV_TEMPLATE_PATH}" ]]; then
  echo "Missing environment template: ${ENV_TEMPLATE_PATH}" >&2
  exit 1
fi

if [[ ! -d "${TARGET_DIR}" ]]; then
  echo "Target directory does not exist: ${TARGET_DIR}" >&2
  exit 1
fi

if [[ "${DRY_RUN}" != "1" ]] && ! command -v systemctl >/dev/null 2>&1; then
  echo "systemctl is required but was not found" >&2
  exit 1
fi

UNIT_DIR="/etc/systemd/system"
if [[ "${EUID}" -eq 0 ]]; then
  INSTALL_PREFIX=()
  SYSTEMCTL_CMD=(systemctl)
else
  if ! command -v sudo >/dev/null 2>&1; then
    echo "sudo is required for system service installation" >&2
    exit 1
  fi
  if [[ "${DRY_RUN}" != "1" ]] && ! sudo -n true >/dev/null 2>&1; then
    echo "system service installation requires root or passwordless sudo for non-interactive execution" >&2
    exit 1
  fi
  INSTALL_PREFIX=(sudo)
  SYSTEMCTL_CMD=(sudo systemctl)
fi

if [[ "${EUID}" -eq 0 && -n "${SUDO_USER:-}" ]]; then
  SERVICE_USER="${SUDO_USER}"
else
  SERVICE_USER="$(id -un)"
fi

if [[ "${SERVICE_USER}" == "root" ]]; then
  echo "root is not allowed as the systemd User= account; run the installer as a non-root SSH user and escalate with sudo only for systemd writes" >&2
  exit 1
fi

if [[ -z "${ENV_FILE}" ]]; then
  ENV_FILE="/etc/${SERVICE_NAME}/${SERVICE_NAME}.env"
fi

UNIT_PATH="${UNIT_DIR}/${SERVICE_NAME}.service"
ENV_DIR="$(dirname "${ENV_FILE}")"
USER_DIRECTIVE="User=${SERVICE_USER}"
GROUP_DIRECTIVE=""

escape_sed_replacement() {
  printf '%s' "$1" | sed -e 's/[&|\\]/\\&/g'
}

strip_wrapping_quotes() {
  local value="$1"
  local first_char=""
  local last_char=""
  if [[ ${#value} -ge 2 ]]; then
    first_char="${value:0:1}"
    last_char="${value: -1}"
    if [[ "${first_char}" == "${last_char}" && ( "${first_char}" == '"' || "${first_char}" == "'" ) ]]; then
      value="${value:1:${#value}-2}"
    fi
  fi
  printf '%s' "${value}"
}

load_env_value() {
  local key="$1"
  local default_value="$2"
  local line=""
  local raw_key=""
  local raw_value=""

  if [[ ! -f "${ENV_FILE}" ]]; then
    printf '%s' "${default_value}"
    return
  fi

  while IFS= read -r line || [[ -n "${line}" ]]; do
    [[ -z "${line//[[:space:]]/}" ]] && continue
    [[ "${line}" =~ ^[[:space:]]*# ]] && continue
    line="${line#export }"
    if [[ "${line}" =~ ^([A-Za-z_][A-Za-z0-9_]*)=(.*)$ ]]; then
      raw_key="${BASH_REMATCH[1]}"
      raw_value="${BASH_REMATCH[2]}"
      if [[ "${raw_key}" == "${key}" ]]; then
        printf '%s' "$(strip_wrapping_quotes "${raw_value}")"
        return
      fi
    fi
  done < "${ENV_FILE}"

  printf '%s' "${default_value}"
}

run_as_service_user() {
  if [[ "$(id -un)" == "${SERVICE_USER}" ]]; then
    "$@"
    return
  fi
  if command -v sudo >/dev/null 2>&1; then
    sudo -u "${SERVICE_USER}" -- "$@"
    return
  fi
  if command -v runuser >/dev/null 2>&1; then
    runuser -u "${SERVICE_USER}" -- "$@"
    return
  fi
  echo "Unable to run access checks as ${SERVICE_USER}; install sudo or runuser" >&2
  return 1
}

check_service_user_path() {
  local path="$1"
  local description="$2"
  local flag="$3"

  if [[ ! -e "${path}" ]]; then
    echo "Warning: ${description} does not exist yet: ${path}" >&2
    return
  fi

  if ! run_as_service_user test "${flag}" "${path}"; then
    echo "Service user ${SERVICE_USER} cannot access ${description}: ${path}" >&2
    exit 1
  fi
}

preflight_service_user_access() {
  local spool_dir=""
  local summary_path=""
  local conn_log_path=""
  local dns_log_path=""
  local weird_log_path=""
  local notice_log_path=""
  local capture_loss_log_path=""
  local stats_log_path=""

  if ! id -u "${SERVICE_USER}" >/dev/null 2>&1; then
    echo "Service user does not exist: ${SERVICE_USER}" >&2
    exit 1
  fi

  spool_dir="$(load_env_value "ZEEK_MCP_SPOOL_DIR" "/var/log/zeek/current")"
  summary_path="$(load_env_value "ZEEK_MCP_SUMMARY_PATH" "/var/lib/zeek-mcp/latest-summary.json")"
  conn_log_path="$(load_env_value "ZEEK_MCP_CONN_LOG_PATH" "${spool_dir}/conn.log")"
  dns_log_path="$(load_env_value "ZEEK_MCP_DNS_LOG_PATH" "${spool_dir}/dns.log")"
  weird_log_path="$(load_env_value "ZEEK_MCP_WEIRD_LOG_PATH" "${spool_dir}/weird.log")"
  notice_log_path="$(load_env_value "ZEEK_MCP_NOTICE_LOG_PATH" "${spool_dir}/notice.log")"
  capture_loss_log_path="$(load_env_value "ZEEK_MCP_CAPTURE_LOSS_LOG_PATH" "${spool_dir}/capture_loss.log")"
  stats_log_path="$(load_env_value "ZEEK_MCP_STATS_LOG_PATH" "${spool_dir}/stats.log")"

  check_service_user_path "${TARGET_DIR}" "deployment directory" "-x"
  check_service_user_path "${TARGET_DIR}/scripts/run_server.sh" "systemd runner script" "-x"
  check_service_user_path "${TARGET_DIR}/${VENV_DIR}/bin/python" "virtualenv python" "-x"
  check_service_user_path "${summary_path}" "summary file" "-r"
  check_service_user_path "${conn_log_path}" "conn log" "-r"
  check_service_user_path "${dns_log_path}" "dns log" "-r"
  check_service_user_path "${weird_log_path}" "weird log" "-r"
  check_service_user_path "${notice_log_path}" "notice log" "-r"
  check_service_user_path "${capture_loss_log_path}" "capture loss log" "-r"
  check_service_user_path "${stats_log_path}" "stats log" "-r"
}

rendered_unit="$(mktemp)"
trap 'rm -f "${rendered_unit}"' EXIT

sed \
  -e "s|__DESCRIPTION__|$(escape_sed_replacement "${DESCRIPTION}")|g" \
  -e "s|__USER_DIRECTIVE__|$(escape_sed_replacement "${USER_DIRECTIVE}")|g" \
  -e "s|__GROUP_DIRECTIVE__|$(escape_sed_replacement "${GROUP_DIRECTIVE}")|g" \
  -e "s|__TARGET_DIR__|$(escape_sed_replacement "${TARGET_DIR}")|g" \
  -e "s|__VENV_DIR__|$(escape_sed_replacement "${VENV_DIR}")|g" \
  -e "s|__ENV_FILE__|$(escape_sed_replacement "${ENV_FILE}")|g" \
  "${TEMPLATE_PATH}" > "${rendered_unit}"

if [[ "${DRY_RUN}" == "1" ]]; then
  echo "Dry run enabled. No changes will be made."
  echo "Scope: system"
  echo "Service: ${SERVICE_NAME}"
  echo "Unit path: ${UNIT_PATH}"
  echo "Env file: ${ENV_FILE}"
  echo "--- rendered unit ---"
  cat "${rendered_unit}"
  exit 0
fi

"${INSTALL_PREFIX[@]}" install -d "${UNIT_DIR}"
"${INSTALL_PREFIX[@]}" install -d "${ENV_DIR}"
"${INSTALL_PREFIX[@]}" install -m 0644 "${rendered_unit}" "${UNIT_PATH}"

if [[ ! -f "${ENV_FILE}" ]]; then
  "${INSTALL_PREFIX[@]}" install -m 0644 "${ENV_TEMPLATE_PATH}" "${ENV_FILE}"
  echo "Created environment file: ${ENV_FILE}"
else
  echo "Keeping existing environment file: ${ENV_FILE}"
fi

preflight_service_user_access

"${SYSTEMCTL_CMD[@]}" daemon-reload
"${SYSTEMCTL_CMD[@]}" enable "${SERVICE_NAME}"
"${SYSTEMCTL_CMD[@]}" restart "${SERVICE_NAME}"
"${SYSTEMCTL_CMD[@]}" status "${SERVICE_NAME}" --no-pager

echo "Installed systemd unit: ${UNIT_PATH}"
