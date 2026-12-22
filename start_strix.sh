#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# STRIX Hybrid CTF V1 (V1.0.0) — Manual Start Helper (Works with or without systemd / WSL2)
# Honors STRIX_CTF_HOME, STRIX_CTF_ROUTER_PORT (9192), STRIX_CTF_DASHBOARD_PORT (9195), STRIX_CTF_BRAIN_PORT (9196)
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STRIX_DIR="${STRIX_CTF_HOME:-${SCRIPT_DIR}}"
if [[ "${STRIX_DIR}" == *"/.strix"* || "${STRIX_DIR%/}" == *".strix" || "${STRIX_DIR}" == *"strix-portable"* ]]; then
  echo "[ERROR] Refusing protected Enterprise directory '${STRIX_DIR}'." >&2
  exit 2
fi

ROUTER_PORT="${STRIX_CTF_ROUTER_PORT:-${STRIX_ROUTER_PORT:-9192}}"
DASH_PORT="${STRIX_CTF_DASHBOARD_PORT:-${STRIX_DASHBOARD_PORT:-9195}}"
BRAIN_PORT="${STRIX_CTF_BRAIN_PORT:-${STRIX_BRAIN_PORT:-9196}}"
for _p in "${ROUTER_PORT}" "${DASH_PORT}" "${BRAIN_PORT}"; do
  if [[ "${_p}" == "9092" || "${_p}" == "9095" || "${_p}" == "9096" ]]; then
    echo "[ERROR] Refusing reserved Enterprise port ${_p}. Use STRIX CTF ports (default 9192/9195/9196)." >&2
    exit 2
  fi
done

STRIX_CTF_HOME="${STRIX_DIR}" \
STRIX_CTF_ROUTER_PORT="${ROUTER_PORT}" \
STRIX_CTF_DASHBOARD_PORT="${DASH_PORT}" \
STRIX_CTF_BRAIN_PORT="${BRAIN_PORT}" \
  bash "${STRIX_DIR}/start_strix_ctf.sh"

# Read actual active ports in case STRIX_AUTO_PORT=1 selected alternate ports
if [[ -f "${STRIX_DIR}/logs/active_ports.env" ]]; then
  while IFS='=' read -r _ak _av; do
    case "${_ak}" in
      STRIX_CTF_ROUTER_PORT) ROUTER_PORT="${_av}" ;;
      STRIX_CTF_DASHBOARD_PORT) DASH_PORT="${_av}" ;;
      STRIX_CTF_BRAIN_PORT) BRAIN_PORT="${_av}" ;;
    esac
  done < "${STRIX_DIR}/logs/active_ports.env"
fi

c1="$(curl -s -o /dev/null -w "%{http_code}" --max-time 2 "http://127.0.0.1:${ROUTER_PORT}/health" || echo 000)"
c2="$(curl -s -o /dev/null -w "%{http_code}" --max-time 2 "http://127.0.0.1:${DASH_PORT}/" || echo 000)"
c3="$(curl -s -o /dev/null -w "%{http_code}" --max-time 2 "http://127.0.0.1:${BRAIN_PORT}/brain" || echo 000)"
if [[ "${c1}" == "200" && "${c2}" == "200" && "${c3}" == "200" ]]; then
  echo "STRIX Hybrid CTF V1 is LIVE!"
  echo "  Router:        http://127.0.0.1:${ROUTER_PORT}/health"
  echo "  CTF Dashboard: http://127.0.0.1:${DASH_PORT}/"
  echo "  Visual Brain:  http://127.0.0.1:${BRAIN_PORT}/brain"
  exit 0
fi

echo "Warning: services are still starting or unavailable. Check logs in ${STRIX_DIR}/logs/" >&2
exit 1
