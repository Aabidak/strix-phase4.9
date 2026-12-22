#!/usr/bin/env bash
# ==============================================================================
# STRIX Hybrid CTF V1 (V1.0.0) — Quick Setup Wrapper (Delegates to ./install.sh)
# ==============================================================================
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ "$#" -gt 0 ]]; then
  exec bash "${SCRIPT_DIR}/install.sh" "$@"
fi
STRIX_CTF_HOME="${STRIX_CTF_HOME:-${SCRIPT_DIR}}" \
  bash "${SCRIPT_DIR}/install.sh" --no-sudo --skip-docker --skip-venvs --skip-systemd
STRIX_CTF_HOME="${STRIX_CTF_HOME:-${SCRIPT_DIR}}" \
  bash "${SCRIPT_DIR}/start_strix.sh"
