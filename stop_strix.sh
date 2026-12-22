#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# STRIX Hybrid CTF V1 (V1.0.0) — Safe Service Stopper (isolated strix-ctf-* only)
# Never touches Enterprise ~/.strix services or foreign processes.
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STRIX_DIR="${STRIX_CTF_HOME:-${SCRIPT_DIR}}"
if [[ "${STRIX_DIR}" == *"/.strix"* || "${STRIX_DIR%/}" == *".strix" || "${STRIX_DIR}" == *"strix-portable"* ]]; then
  echo "[ERROR] Refusing protected Enterprise directory '${STRIX_DIR}'." >&2
  exit 2
fi

if command -v systemctl >/dev/null 2>&1 && systemctl --user status >/dev/null 2>&1; then
  for unit in strix-ctf-visual-brain.service strix-ctf-dashboard.service strix-ctf-router.service; do
    unit_file="${HOME}/.config/systemd/user/${unit}"
    if [[ -f "${unit_file}" ]] && grep -Fq "${STRIX_DIR}" "${unit_file}" 2>/dev/null; then
      if systemctl --user is-active --quiet "${unit}" 2>/dev/null; then
        systemctl --user stop "${unit}" || true
        echo "[STOP] Stopped systemd unit ${unit}"
      fi
    fi
  done
fi

STRIX_CTF_HOME="${STRIX_DIR}" bash "${STRIX_DIR}/stop_strix_ctf.sh"
