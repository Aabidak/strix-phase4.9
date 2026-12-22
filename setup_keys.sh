#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# STRIX Hybrid CTF V1 (V1.0.0) — Easy API Key Loader (`./setup_keys.sh`)
# Reads `api_keys.env` (KEY=VALUE) and writes atomically (chmod 600) into
# $STRIX_CTF_HOME/config/api_keys.env and $STRIX_CTF_HOME/router_keys.env.
# Never touches ~/.strix or Enterprise services, and never prints raw key values.
# ==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STRIX_DIR="${STRIX_CTF_HOME:-${HOME}/strix-ctf}"
if [[ "${STRIX_DIR}" == *"/.strix"* || "${STRIX_DIR%/}" == *".strix" || "${STRIX_DIR}" == *"strix-portable"* ]]; then
  echo "[ERROR] Refusing protected Enterprise directory '${STRIX_DIR}'." >&2
  exit 2
fi
if [[ ! -d "${STRIX_DIR}" && -f "${SCRIPT_DIR}/strix_router.py" ]]; then
  STRIX_DIR="${SCRIPT_DIR}"
fi

ENV_FILE="${1:-}"
if [[ -z "${ENV_FILE}" ]]; then
  if [[ -f "${SCRIPT_DIR}/api_keys.env" ]]; then
    ENV_FILE="${SCRIPT_DIR}/api_keys.env"
  elif [[ -f "${STRIX_DIR}/api_keys.env" ]]; then
    ENV_FILE="${STRIX_DIR}/api_keys.env"
  elif [[ -f "${STRIX_DIR}/config/api_keys.env" ]]; then
    ENV_FILE="${STRIX_DIR}/config/api_keys.env"
  else
    ENV_FILE="${SCRIPT_DIR}/api_keys.env"
  fi
fi

if [[ ! -f "${ENV_FILE}" ]]; then
  echo "Error: ${ENV_FILE} not found."
  echo "Run: cp ${SCRIPT_DIR}/api_keys.env.example ${SCRIPT_DIR}/api_keys.env"
  echo "Then paste your API key(s) after '=' and re-run ./setup_keys.sh"
  exit 1
fi

ROUTER_PORT="${STRIX_CTF_ROUTER_PORT:-${STRIX_ROUTER_PORT:-9192}}"
if [[ -f "${STRIX_DIR}/logs/active_ports.env" && -z "${STRIX_CTF_ROUTER_PORT:-}" && -z "${STRIX_ROUTER_PORT:-}" ]]; then
  while IFS='=' read -r _ak _av; do
    [[ "${_ak}" == "STRIX_CTF_ROUTER_PORT" ]] && ROUTER_PORT="${_av}"
  done < "${STRIX_DIR}/logs/active_ports.env"
fi
if [[ "${ROUTER_PORT}" == "9092" || "${ROUTER_PORT}" == "9095" || "${ROUTER_PORT}" == "9096" ]]; then
  echo "[ERROR] Refusing reserved Enterprise port ${ROUTER_PORT}." >&2
  exit 2
fi

VENV_PY="${STRIX_DIR}/.venv/bin/python"
[[ -x "${VENV_PY}" ]] || VENV_PY="$(command -v python3)"

# Safely write normalized key files (0600, atomic replace) and map OPENAI_DIRECT_API_KEY -> OPENAI_API_KEY
"${VENV_PY}" - "${ENV_FILE}" "${STRIX_DIR}" <<'PY'
import os, re, sys, tempfile
from pathlib import Path

src = Path(sys.argv[1])
strix_dir = Path(sys.argv[2])
cfg_dir = strix_dir / "config"
cfg_dir.mkdir(parents=True, exist_ok=True)

def is_placeholder(val: str) -> bool:
    v = val.strip().strip('"').strip("'")
    if not v:
        return True
    lo = v.lower()
    return any(t in lo for t in ("your_", "placeholder", "replace_with", "put_your", "change_me", "paste_your", "example", "<"))

raw_lines = src.read_text(encoding="utf-8", errors="ignore").splitlines()
kv: dict[str, str] = {}
for ln in raw_lines:
    s = ln.strip()
    if not s or s.startswith("#") or "=" not in s:
        continue
    k, v = s.split("=", 1)
    kv[k.strip()] = v.strip().strip('"').strip("'")

direct_openai = kv.get("OPENAI_DIRECT_API_KEY", "")
cur_openai = kv.get("OPENAI_API_KEY", "")
out_lines = list(raw_lines)
configured_names: list[str] = []
if not is_placeholder(direct_openai) and is_placeholder(cur_openai):
    replaced = False
    for idx, ln in enumerate(out_lines):
        s = ln.strip()
        if s and not s.startswith("#") and s.split("=", 1)[0].strip() == "OPENAI_API_KEY":
            out_lines[idx] = f"OPENAI_API_KEY={direct_openai}"
            replaced = True
            break
    if not replaced:
        out_lines.append(f"OPENAI_API_KEY={direct_openai}")
    kv["OPENAI_API_KEY"] = direct_openai

for k, v in sorted(kv.items()):
    if k.endswith(("_KEY", "_TOKEN", "_KEYS")) or k == "OLLAMA_ENABLED":
        if k == "OLLAMA_ENABLED" and v in ("1", "true", "yes", "on"):
            configured_names.append(k)
        elif k != "OLLAMA_ENABLED" and not is_placeholder(v):
            configured_names.append(k)

payload = "\n".join(out_lines) + "\n"
for target in (cfg_dir / "api_keys.env", strix_dir / "router_keys.env"):
    fd, tmp_name = tempfile.mkstemp(dir=str(target.parent), prefix=".keys_tmp_")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, target)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise

print(f"Configured providers ({len(configured_names)}): {', '.join(configured_names) if configured_names else 'none (offline mode)'}")
PY

# Wire EnvironmentFile into isolated strix-ctf-router.service if present, and reload appropriate runtime
UNIT_FILE="${HOME}/.config/systemd/user/strix-ctf-router.service"
ROUTER_ENV="${STRIX_DIR}/router_keys.env"
restarted_systemd=0
if [[ -f "${UNIT_FILE}" ]] && ! grep -qE "^EnvironmentFile=" "${UNIT_FILE}"; then
  sed -i "/^\[Service\]/a EnvironmentFile=-${ROUTER_ENV}" "${UNIT_FILE}"
fi

if [[ "${STRIX_SKIP_SYSTEMD:-0}" -eq 0 ]] && [[ -f "${UNIT_FILE}" ]] && command -v systemctl >/dev/null 2>&1; then
  if systemctl --user is-active --quiet strix-ctf-router.service 2>/dev/null; then
    systemctl --user daemon-reload || true
    systemctl --user restart strix-ctf-router.service || true
    if systemctl --user is-active --quiet strix-ctf-dashboard.service 2>/dev/null; then
      systemctl --user restart strix-ctf-dashboard.service || true
    fi
    restarted_systemd=1
  fi
fi

if [[ "${restarted_systemd}" -eq 0 ]]; then
  if [[ -x "${STRIX_DIR}/stop_strix.sh" && -x "${STRIX_DIR}/start_strix.sh" ]]; then
    STRIX_CTF_HOME="${STRIX_DIR}" bash "${STRIX_DIR}/stop_strix.sh" >/dev/null 2>&1 || true
    STRIX_CTF_HOME="${STRIX_DIR}" bash "${STRIX_DIR}/start_strix.sh" >/dev/null 2>&1 || true
  fi
fi

sleep 1
code="$(curl -s -o /dev/null -w "%{http_code}" --max-time 4 "http://127.0.0.1:${ROUTER_PORT}/health" || echo "000")"
echo "STRIX CTF router reloaded -> http://127.0.0.1:${ROUTER_PORT}/health (HTTP ${code})"
echo "Done! Your API keys are saved securely (chmod 600) in:"
echo "  - ${STRIX_DIR}/config/api_keys.env"
echo "  - ${STRIX_DIR}/router_keys.env"
