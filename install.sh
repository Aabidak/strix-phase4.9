#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# STRIX Hybrid CTF V1 (V1.0.0) — Portable One-Command Installer
# Supported: Kali Linux, Ubuntu, Debian, WSL2 (x86_64 Linux)
# Installs cleanly into ${STRIX_CTF_HOME:-$HOME/strix-ctf} (never touches ~/.strix).
#
# Optional Flags:
#   --no-sudo        Skip apt-get OS dependency installation
#   --skip-venvs     Skip optional extra analytical packages (requirements-v82-core.txt)
#   --skip-core-venv Skip creating core Python .venv (use system python3 directly)
#   --skip-docker    Skip pulling ghcr.io/usestrix/strix-sandbox:1.4.2
#   --skip-systemd   Skip installing/starting systemd user services (use ./start_strix.sh instead)
#   --skip-shell-rc  Do not append CLI PATH to ~/.bashrc or ~/.zshrc
# ==============================================================================

NO_SUDO=0
SKIP_VENVS=0
SKIP_CORE_VENV=0
SKIP_DOCKER=0
SKIP_SYSTEMD=0
SKIP_SHELL_RC="${STRIX_SKIP_SHELL_RC:-0}"
for arg in "$@"; do
  case "$arg" in
    --no-sudo) NO_SUDO=1 ;;
    --skip-venvs) SKIP_VENVS=1 ;;
    --skip-core-venv) SKIP_CORE_VENV=1 ;;
    --skip-docker) SKIP_DOCKER=1 ;;
    --skip-systemd) SKIP_SYSTEMD=1 ;;
    --skip-shell-rc) SKIP_SHELL_RC=1 ;;
    -h|--help)
      sed -n '4,16p' "${BASH_SOURCE[0]}"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg (run ./install.sh --help)" >&2
      exit 2
      ;;
  esac
done

ARCH="$(uname -m || true)"
if [[ "${ARCH}" != "x86_64" ]]; then
  echo "Warning: bin/strix.real is an x86_64 Linux binary (detected: ${ARCH}). Emulation/binfmt may be required." >&2
fi

REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
TARGET_HOME="${HOME}"
STRIX_DIR="${STRIX_CTF_HOME:-${TARGET_HOME}/strix-ctf}"
if [[ "${STRIX_DIR}" == *"/.strix"* || "${STRIX_DIR%/}" == *".strix" || "${STRIX_DIR}" == *"strix-portable"* ]]; then
  echo "[ERROR] Refusing protected path '${STRIX_DIR}' — STRIX Hybrid CTF V1 must install outside ~/.strix." >&2
  exit 2
fi

ROUTER_PORT="${STRIX_CTF_ROUTER_PORT:-9192}"
DASH_PORT="${STRIX_CTF_DASHBOARD_PORT:-9195}"
BRAIN_PORT="${STRIX_CTF_BRAIN_PORT:-9196}"
for _p in "${ROUTER_PORT}" "${DASH_PORT}" "${BRAIN_PORT}"; do
  if [[ "${_p}" == "9092" || "${_p}" == "9095" || "${_p}" == "9096" ]]; then
    echo "[ERROR] Refusing reserved Enterprise port ${_p}. Use STRIX CTF ports (default 9192/9195/9196)." >&2
    exit 2
  fi
done

SYSTEMD_USER_DIR="${TARGET_HOME}/.config/systemd/user"
DESKTOP_ROOT="${TARGET_HOME}/Desktop/Strix_Hybrid-CTF_V1"
EXPECTED_REAL_SHA="4d1c8f24e191098c3c575fea34cea663cae3b6c557823927161e89cd0ef483e8"
RELEASE_BIN_URL="https://github.com/Aabidak/Strix-CTF-V1/releases/download/v1.0.0/strix-linux-x86_64.real"

echo "=================================================================="
echo "  STRIX Hybrid CTF V1 (V1.0.0) — Automated Setup"
echo "  Technical ID:   Strix_Hybrid-CTF_V1"
echo "  Install Target: ${STRIX_DIR}"
echo "  Ports:          Router :${ROUTER_PORT} | Dashboard :${DASH_PORT} | Brain :${BRAIN_PORT}"
echo "=================================================================="

echo "[1/9] Checking OS prerequisites..."
if [[ "${NO_SUDO}" -eq 0 ]] && command -v apt-get >/dev/null 2>&1; then
  need_apt=0
  for cmd_req in python3 git curl jq zstd sqlite3 rsync tmux; do
    if ! command -v "${cmd_req}" >/dev/null 2>&1; then
      need_apt=1
      break
    fi
  done
  if ! python3 -m venv --help >/dev/null 2>&1 || ! python3 -m pip --version >/dev/null 2>&1; then
    need_apt=1
  fi
  _has_deb_pkg() {
    local pkg="$1" arch=""
    command -v dpkg-query >/dev/null 2>&1 || return 1
    arch="$(dpkg --print-architecture 2>/dev/null || true)"
    dpkg-query -W -f='${Status}\n' "${pkg}" ${arch:+"${pkg}:${arch}"} 2>/dev/null | grep -q "install ok installed"
  }
  if command -v dpkg-query >/dev/null 2>&1; then
    if ! _has_deb_pkg libpango-1.0-0 || ! _has_deb_pkg libcairo2; then
      need_apt=1
    fi
  elif command -v ldconfig >/dev/null 2>&1; then
    if ! ldconfig -p 2>/dev/null | grep -q "libpango-1.0.so" || ! ldconfig -p 2>/dev/null | grep -q "libcairo.so"; then
      need_apt=1
    fi
  fi
  if [[ "${need_apt}" -eq 1 ]]; then
    sudo apt-get update -qq || true
    sudo apt-get install -y -qq python3 python3-venv python3-pip git curl jq zstd sqlite3 rsync tmux \
      libpango-1.0-0 libharfbuzz0b libpangoft2-1.0-0 libcairo2 libgdk-pixbuf-2.0-0 || true
    sudo apt-get install -y -qq file binutils openssl exiftool binwalk tshark gdb radare2 || true
  else
    echo "  -> All required OS packages & WeasyPrint libraries already present."
  fi
fi

if ! command -v python3 >/dev/null 2>&1; then
  echo "Error: python3 (>=3.10) is required. Install it first: sudo apt install python3 python3-venv python3-pip" >&2
  exit 1
fi

echo "[2/9] Preparing STRIX Hybrid CTF V1 files in ${STRIX_DIR}..."
mkdir -p "${STRIX_DIR}" "${STRIX_DIR}/logs" "${STRIX_DIR}/ctf_projects" \
         "${STRIX_DIR}/sessions" "${STRIX_DIR}/strix_runs" "${STRIX_DIR}/ctf_workspace" \
         "${STRIX_DIR}/run" "${DESKTOP_ROOT}"

REPO_REAL="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "${REPO_DIR}")"
STRIX_REAL="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "${STRIX_DIR}")"
if [[ "${REPO_REAL}" != "${STRIX_REAL}" ]]; then
  if command -v rsync >/dev/null 2>&1; then
    rsync -a \
      --exclude='.git' \
      --exclude='.venv' \
      --exclude='venv' \
      --exclude='logs' \
      --exclude='run' \
      --exclude='strix_runs' \
      --exclude='ctf_projects' \
      --exclude='ctf_workspace' \
      --exclude='sessions' \
      --exclude='__pycache__' \
      --exclude='api_keys.env' \
      --exclude='router_keys.env' \
      --exclude='config/api_keys.env' \
      --exclude='config/cli-config.private.json' \
      "${REPO_DIR}/" "${STRIX_DIR}/"
  else
    cp -a "${REPO_DIR}/." "${STRIX_DIR}/"
    rm -rf "${STRIX_DIR}/.git" "${STRIX_DIR}/api_keys.env" "${STRIX_DIR}/router_keys.env" \
           "${STRIX_DIR}/config/api_keys.env" "${STRIX_DIR}/config/cli-config.private.json"
  fi
else
  echo "  -> Running in-place inside ${STRIX_DIR}."
fi
ln -sfn "${STRIX_DIR}/strix_runs" "${STRIX_DIR}/ctf_workspace/strix_runs"

chmod +x "${STRIX_DIR}/bin/"* "${STRIX_DIR}/"*.sh 2>/dev/null || true
[[ -f "${STRIX_DIR}/scripts/manage_keys.py" ]] && chmod +x "${STRIX_DIR}/scripts/manage_keys.py"

echo "[3/9] Verifying native binary (bin/strix.real) & Dual CTF Knowledge Base..."
for bigf in "bin/strix.real" "knowledge-base/strix_kb.db" "knowledge-base/strix_ctf_expanded_kb.db"; do
  if ls "${STRIX_DIR}/${bigf}.part_"* >/dev/null 2>&1; then
    if [[ ! -f "${STRIX_DIR}/${bigf}" ]]; then
      cat "${STRIX_DIR}/${bigf}.part_"* > "${STRIX_DIR}/${bigf}"
    fi
    rm -f "${STRIX_DIR}/${bigf}.part_"*
  fi
done

REAL_BIN="${STRIX_DIR}/bin/strix.real"
_sha256_of() { sha256sum "$1" | awk '{print $1}'; }
if [[ -f "${REAL_BIN}" && "$(_sha256_of "${REAL_BIN}")" == "${EXPECTED_REAL_SHA}" ]]; then
  echo "  -> Native runtime bin/strix.real verified (SHA-256 OK)."
else
  echo "  -> Downloading bin/strix.real from GitHub Release v1.0.0..."
  tmp_bin="$(mktemp "${STRIX_DIR}/bin/.strix.real.tmp.XXXXXX")"
  if curl -fL --progress-bar "${RELEASE_BIN_URL}" -o "${tmp_bin}"; then
    got_sha="$(_sha256_of "${tmp_bin}")"
    if [[ "${got_sha}" != "${EXPECTED_REAL_SHA}" ]]; then
      rm -f "${tmp_bin}"
      echo "[ERROR] Downloaded binary SHA-256 mismatch! Got ${got_sha}, expected ${EXPECTED_REAL_SHA}" >&2
      exit 1
    fi
    chmod 0755 "${tmp_bin}"
    mv "${tmp_bin}" "${REAL_BIN}"
    echo "  -> Native runtime installed and verified (SHA-256 OK)."
  else
    rm -f "${tmp_bin}"
    echo "  -> Warning: could not download bin/strix.real now (offline?). Re-run ./install.sh when online." >&2
  fi
fi

for kb_db in "${STRIX_DIR}/knowledge-base/strix_kb.db" "${STRIX_DIR}/knowledge-base/strix_ctf_expanded_kb.db"; do
  if [[ -f "${kb_db}" ]]; then
    echo "  -> KB verified: $(basename "${kb_db}") ($(du -h "${kb_db}" | cut -f1))"
  else
    echo "  -> Warning: missing ${kb_db}" >&2
  fi
done

echo "[4/9] Setting up Python virtual environment & V1 runtime packages..."
CORE_PY="$(command -v python3)"
if [[ "${SKIP_CORE_VENV}" -eq 0 ]]; then
  if [[ ! -x "${STRIX_DIR}/.venv/bin/python" ]]; then
    python3 -m venv --system-site-packages "${STRIX_DIR}/.venv" || python3 -m venv "${STRIX_DIR}/.venv"
  fi
  ln -sfn ".venv" "${STRIX_DIR}/venv"
  CORE_PY="${STRIX_DIR}/.venv/bin/python"
  if [[ -f "${STRIX_DIR}/requirements.txt" ]]; then
    "${STRIX_DIR}/.venv/bin/pip" install --quiet --upgrade pip || true
    "${STRIX_DIR}/.venv/bin/pip" install --quiet -r "${STRIX_DIR}/requirements.txt" || {
      echo "  -> Note: pip install returned non-zero; continuing with system-site-packages."
    }
  fi
fi

if [[ "${SKIP_VENVS}" -eq 0 && -f "${STRIX_DIR}/requirements-v82-core.txt" && -x "${STRIX_DIR}/.venv/bin/pip" ]]; then
  echo "  -> Installing optional analytical libraries (requirements-v82-core.txt)..."
  "${STRIX_DIR}/.venv/bin/pip" install --quiet -r "${STRIX_DIR}/requirements-v82-core.txt" || true
fi

echo "[5/9] Relocating local paths, MCP configs & private 0600 templates..."
mkdir -p "${STRIX_DIR}/config"
if [[ ! -f "${STRIX_DIR}/config/mcp-config.json" && -f "${STRIX_DIR}/config/mcp-config.example.json" ]]; then
  cp "${STRIX_DIR}/config/mcp-config.example.json" "${STRIX_DIR}/config/mcp-config.json"
fi
for pair in \
  "config/api_keys.env.example:config/api_keys.env" \
  "config/cli-config.example.json:config/cli-config.json" \
  "config/providers.example.json:config/providers.json" \
  "config/settings.example.json:config/settings.json"; do
  src="${pair%%:*}"
  dst="${pair##*:}"
  if [[ ! -f "${STRIX_DIR}/${dst}" && -f "${STRIX_DIR}/${src}" ]]; then
    cp "${STRIX_DIR}/${src}" "${STRIX_DIR}/${dst}"
    chmod 600 "${STRIX_DIR}/${dst}"
  fi
done
for priv in config/api_keys.env config/cli-config.json config/cli-config.private.json config/providers.json config/settings.json router_keys.env; do
  [[ -f "${STRIX_DIR}/${priv}" ]] && chmod 600 "${STRIX_DIR}/${priv}"
done

STRIX_DIR_ENV="${STRIX_DIR}" CORE_PY_ENV="${CORE_PY}" DESKTOP_ENV="${DESKTOP_ROOT}" TARGET_HOME_ENV="${TARGET_HOME}" "${CORE_PY}" - <<'PY'
import json, os, re, sys
from pathlib import Path

strix_dir = Path(os.environ["STRIX_DIR_ENV"])
core_py = os.environ["CORE_PY_ENV"]
desktop_dir = os.environ["DESKTOP_ENV"]
target_home = os.environ["TARGET_HOME_ENV"]

_RE_HOME_STRIX = re.compile(r"/home/[A-Za-z0-9._-]+/\.strix")
_RE_HOME_REPORTS = re.compile(r"/home/[A-Za-z0-9._-]+/Desktop/Strix-Reports")
_RE_HOME_ROOT = re.compile(r"/home/[A-Za-z0-9._-]+(?=/|$|\"|'|\s)")

mcp_candidates = [
    strix_dir / "config" / "mcp-config.json",
    strix_dir / "mcp-config.json",
]
for mcp_path in mcp_candidates:
    if not mcp_path.is_file():
        continue
    raw = mcp_path.read_text(encoding="utf-8")
    raw = (
        raw.replace("$STRIX_CTF_HOME", str(strix_dir))
        .replace("${STRIX_CTF_HOME}", str(strix_dir))
        .replace("$STRIX_HOME", str(strix_dir))
        .replace("${STRIX_HOME}", str(strix_dir))
        .replace("~/.strix", str(strix_dir))
    )
    raw = _RE_HOME_STRIX.sub(str(strix_dir), raw)
    try:
        data = json.loads(raw)
    except Exception:
        continue
    if isinstance(data, list):
        for item in data:
            if isinstance(item, dict) and item.get("command") in ("python3", "/usr/bin/python3"):
                item["command"] = core_py
        mcp_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    elif isinstance(data, dict):
        # Legacy dict format will be replaced cleanly by ensure_canonical_mcp_config_files below
        mcp_path.unlink(missing_ok=True)

sys.path.insert(0, str(strix_dir))
from strix_paths import ensure_canonical_mcp_config_files
ensure_canonical_mcp_config_files(strix_home=strix_dir, ctf_enabled=True)

reg_dir = strix_dir / "skill-registry"
if reg_dir.is_dir():
    for jp in reg_dir.rglob("*.json"):
        txt = jp.read_text(encoding="utf-8", errors="ignore")
        if "/home/" in txt or "~/.strix" in txt:
            txt = txt.replace("~/.strix", str(strix_dir))
            txt = _RE_HOME_STRIX.sub(str(strix_dir), txt)
            txt = txt.replace("~/Desktop/Strix-Reports", desktop_dir)
            txt = _RE_HOME_REPORTS.sub(desktop_dir, txt)
            txt = _RE_HOME_ROOT.sub(target_home, txt)
            jp.write_text(txt, encoding="utf-8")
PY

if [[ -f "${STRIX_DIR}/config/mcp-config.json" ]]; then
  ln -sfn "${STRIX_DIR}/config/mcp-config.json" "${STRIX_DIR}/mcp-servers.json"
fi

echo "[6/9] Installing global commands (sctf / strix-ctf / strix) & shell PATH..."
mkdir -p "${TARGET_HOME}/.local/bin"
ln -sf "${STRIX_DIR}/bin/sctf" "${TARGET_HOME}/.local/bin/sctf"
existing_strix_ctf="$(command -v strix-ctf 2>/dev/null || true)"
if [[ -z "${existing_strix_ctf}" ]]; then
  ln -sf "${STRIX_DIR}/bin/sctf" "${TARGET_HOME}/.local/bin/strix-ctf"
elif [[ "${existing_strix_ctf}" == "${TARGET_HOME}/.local/bin/strix-ctf" ]]; then
  ln -sf "${STRIX_DIR}/bin/sctf" "${TARGET_HOME}/.local/bin/strix-ctf"
else
  echo "  -> Left existing 'strix-ctf' untouched (${existing_strix_ctf})."
fi

if [[ "${SKIP_SHELL_RC}" -eq 0 ]]; then
  if [[ -x "${TARGET_HOME}/.strix/bin/strix" ]]; then
    PATH_LINE="export PATH=\"\$HOME/.local/bin:\$PATH:${STRIX_DIR}/bin\""
  else
    PATH_LINE="export PATH=\"${STRIX_DIR}/bin:\$HOME/.local/bin:\$PATH\""
  fi
  for rc in "${TARGET_HOME}/.bashrc" "${TARGET_HOME}/.zshrc"; do
    if [[ -f "${rc}" ]] && ! grep -Fq "${STRIX_DIR}/bin" "${rc}"; then
      printf '\n# STRIX Hybrid CTF V1 CLI\n%s\n' "${PATH_LINE}" >> "${rc}"
    fi
  done
  if [[ ! -f "${TARGET_HOME}/.bashrc" ]]; then
    printf '# STRIX Hybrid CTF V1 CLI\n%s\n' "${PATH_LINE}" > "${TARGET_HOME}/.bashrc"
  fi
fi

echo "[7/9] Ensuring Docker sandbox image (optional for isolated CLI scans)..."
if [[ "${SKIP_DOCKER}" -eq 0 ]]; then
  if command -v docker >/dev/null 2>&1; then
    if docker image inspect ghcr.io/usestrix/strix-sandbox:1.4.2 >/dev/null 2>&1; then
      echo "  -> Docker sandbox image ghcr.io/usestrix/strix-sandbox:1.4.2 already present."
    else
      docker pull ghcr.io/usestrix/strix-sandbox:1.4.2 || echo "  -> Note: could not pull strix-sandbox:1.4.2 now (pull later with: docker pull ghcr.io/usestrix/strix-sandbox:1.4.2)"
    fi
  else
    echo "  -> Docker not installed yet (Dashboard, Visual Brain, KB & Python CTF tools still work without Docker)."
  fi
fi

echo "[8/9] Configuring isolated background services (strix-ctf-*)..."
if [[ "${SKIP_SYSTEMD}" -eq 0 ]]; then
  mkdir -p "${SYSTEMD_USER_DIR}"

  cat > "${SYSTEMD_USER_DIR}/strix-ctf-router.service" <<EOF
[Unit]
Description=STRIX Hybrid CTF V1 Unified AI Router (:${ROUTER_PORT})
After=network-online.target

[Service]
Type=simple
WorkingDirectory=${STRIX_DIR}
Environment=STRIX_CTF_HOME=${STRIX_DIR}
Environment=STRIX_HOME=${STRIX_DIR}
Environment=STRIX_CTF_ROUTER_PORT=${ROUTER_PORT}
Environment=STRIX_ROUTER_PORT=${ROUTER_PORT}
EnvironmentFile=-${STRIX_DIR}/router_keys.env
ExecStart=${CORE_PY} ${STRIX_DIR}/strix_router.py ${ROUTER_PORT}
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
EOF

  cat > "${SYSTEMD_USER_DIR}/strix-ctf-dashboard.service" <<EOF
[Unit]
Description=STRIX Hybrid CTF V1 Control Center, Report Designer & Visual Brain (:${DASH_PORT} & :${BRAIN_PORT})
After=network-online.target

[Service]
Type=simple
WorkingDirectory=${STRIX_DIR}
Environment=STRIX_CTF_HOME=${STRIX_DIR}
Environment=STRIX_HOME=${STRIX_DIR}
Environment=STRIX_CTF_MODE=1
Environment=PYTHONUNBUFFERED=1
Environment=MALLOC_ARENA_MAX=2
Environment=STRIX_CTF_ROUTER_PORT=${ROUTER_PORT}
Environment=STRIX_CTF_DASHBOARD_PORT=${DASH_PORT}
Environment=STRIX_CTF_BRAIN_PORT=${BRAIN_PORT}
Environment=STRIX_DASHBOARD_PORTS=${DASH_PORT},${BRAIN_PORT}
EnvironmentFile=-${STRIX_DIR}/router_keys.env
ExecStart=${CORE_PY} ${STRIX_DIR}/skill_dashboard.py --host 127.0.0.1 --ports ${DASH_PORT},${BRAIN_PORT} --timeout-graceful-shutdown 2
Restart=always
RestartSec=3

[Install]
WantedBy=default.target
EOF

  cat > "${SYSTEMD_USER_DIR}/strix-ctf-visual-brain.service" <<EOF
[Unit]
Description=STRIX Hybrid CTF V1 Visual Brain (:${BRAIN_PORT} Companion Target)
After=network-online.target strix-ctf-dashboard.service
Requires=strix-ctf-dashboard.service
BindsTo=strix-ctf-dashboard.service

[Service]
Type=oneshot
RemainAfterExit=yes
WorkingDirectory=${STRIX_DIR}
ExecStart=/bin/bash -c 'for i in {1..40}; do curl -fsS http://127.0.0.1:${BRAIN_PORT}/health >/dev/null 2>&1 && exit 0; sleep 0.25; done; exit 1'

[Install]
WantedBy=default.target
EOF

  if command -v systemctl >/dev/null 2>&1 && systemctl --user status >/dev/null 2>&1; then
    bash "${STRIX_DIR}/stop_strix_ctf.sh" >/dev/null 2>&1 || true
    cat > "${STRIX_DIR}/logs/active_ports.env" <<EOF
STRIX_CTF_ROUTER_PORT=${ROUTER_PORT}
STRIX_CTF_DASHBOARD_PORT=${DASH_PORT}
STRIX_CTF_BRAIN_PORT=${BRAIN_PORT}
STRIX_ROUTER_PORT=${ROUTER_PORT}
STRIX_DASHBOARD_PORT=${DASH_PORT}
STRIX_BRAIN_PORT=${BRAIN_PORT}
EOF
    systemctl --user daemon-reload || true
    systemctl --user enable --now strix-ctf-router.service strix-ctf-dashboard.service strix-ctf-visual-brain.service || true
  else
    cat > "${STRIX_DIR}/logs/active_ports.env" <<EOF
STRIX_CTF_ROUTER_PORT=${ROUTER_PORT}
STRIX_CTF_DASHBOARD_PORT=${DASH_PORT}
STRIX_CTF_BRAIN_PORT=${BRAIN_PORT}
STRIX_ROUTER_PORT=${ROUTER_PORT}
STRIX_DASHBOARD_PORT=${DASH_PORT}
STRIX_BRAIN_PORT=${BRAIN_PORT}
EOF
    echo "  -> systemd --user not active (common on WSL2/containers). Start manually anytime with: ${STRIX_DIR}/start_strix.sh"
  fi
else
  cat > "${STRIX_DIR}/logs/active_ports.env" <<EOF
STRIX_CTF_ROUTER_PORT=${ROUTER_PORT}
STRIX_CTF_DASHBOARD_PORT=${DASH_PORT}
STRIX_CTF_BRAIN_PORT=${BRAIN_PORT}
STRIX_ROUTER_PORT=${ROUTER_PORT}
STRIX_DASHBOARD_PORT=${DASH_PORT}
STRIX_BRAIN_PORT=${BRAIN_PORT}
EOF
  echo "  -> Skipped systemd (--skip-systemd). Start manually with: ${STRIX_DIR}/start_strix.sh"
fi

echo "[9/9] Quick live health check..."
if [[ "${SKIP_SYSTEMD}" -eq 0 ]]; then
  sleep 2
  "${STRIX_DIR}/verify_install.sh" || true
fi

echo ""
echo "=================================================================="
echo "  STRIX Hybrid CTF V1 (V1.0.0) installation complete!"
echo "=================================================================="
echo "  Installed in:      ${STRIX_DIR}"
echo "  CTF Control UI:    http://127.0.0.1:${DASH_PORT}/"
echo "  Visual Brain:      http://127.0.0.1:${BRAIN_PORT}/brain"
echo "  AI Model Router:   http://127.0.0.1:${ROUTER_PORT}/health"
echo "  Desktop Reports:   ${DESKTOP_ROOT}/"
echo ""
echo "  NEXT STEP (Optional for AI-assisted mode; offline works now):"
echo "    1) cp api_keys.env.example api_keys.env"
echo "    2) nano api_keys.env              # Add at least ONE free or paid key (Groq, Gemini, OpenRouter, NVIDIA, etc.)"
echo "    3) ./setup_keys.sh                # Saves keys securely (chmod 600) & reloads the AI router"
echo "    4) ${STRIX_DIR}/verify_install.sh # Confirms every component is green!"
echo "=================================================================="
