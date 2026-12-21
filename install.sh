#!/usr/bin/env bash
# ==============================================================================
# STRIX Phase 4.9.2 — Complete Portable CTF Edition Installer
# ==============================================================================
# Self-contained setup inside this repository folder (never touches ~/.strix):
#   - Creates isolated Python virtual environment (.venv)
#   - Installs lightweight dependencies (requirements.txt)
#   - Generates portable config/api_keys.env (placeholders), config/settings.json,
#     and config/mcp-config.json (4 Phase 4.9 MCP servers)
#   - Installs `strix` (main interactive STRIX application) and `strix-ctf` into ~/.local/bin
#   - Audits optional Linux/Kali CTF tools
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export STRIX_HOME="${STRIX_HOME:-$SCRIPT_DIR}"

echo "================================================================"
echo "  STRIX Phase 4.9.2 — Complete Portable CTF Edition Installer"
echo "================================================================"
echo "  Install root: $STRIX_HOME"
echo ""

# 1. Verify Python 3.10+
if ! command -v python3 >/dev/null 2>&1; then
  echo "[ERROR] python3 is required. Install with: sudo apt update && sudo apt install -y python3 python3-venv python3-pip"
  exit 1
fi
PY_VER="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}")')"
echo "[1/5] Found Python $PY_VER"

# 2. Create isolated virtualenv & install minimal requirements
VENV_DIR="$STRIX_HOME/.venv"
if [[ ! -x "$VENV_DIR/bin/python" ]]; then
  echo "[2/5] Creating isolated virtual environment at $VENV_DIR ..."
  python3 -m venv "$VENV_DIR"
else
  echo "[2/5] Reusing existing virtual environment at $VENV_DIR"
fi

echo "      Installing Python packages from requirements.txt ..."
"$VENV_DIR/bin/pip" install --quiet --upgrade pip
"$VENV_DIR/bin/pip" install --quiet -r "$STRIX_HOME/requirements.txt"

# 3. Prepare directories & portable configuration (never overwrite user keys/settings!)
echo "[3/5] Preparing independent data directories & portable configuration ..."
mkdir -p "$STRIX_HOME/logs" "$STRIX_HOME/ctf_projects" "$STRIX_HOME/config" "$HOME/.local/bin"

if [[ ! -f "$STRIX_HOME/config/api_keys.env" ]]; then
  cp "$STRIX_HOME/config/api_keys.env.example" "$STRIX_HOME/config/api_keys.env"
  chmod 600 "$STRIX_HOME/config/api_keys.env"
  echo "      Created $STRIX_HOME/config/api_keys.env (optional — Offline Mode works without API keys)"
else
  echo "      Preserved existing $STRIX_HOME/config/api_keys.env"
fi

if [[ ! -f "$STRIX_HOME/config/cli-config.json" ]]; then
  cp "$STRIX_HOME/config/cli-config.example.json" "$STRIX_HOME/config/cli-config.json"
  chmod 600 "$STRIX_HOME/config/cli-config.json"
fi

# Generate relocated MCP server config (pointing to this installation's venv & STRIX_HOME)
"$VENV_DIR/bin/python" - <<PY
import json, os
from pathlib import Path

home = Path(os.environ["STRIX_HOME"])
py = str(home / ".venv" / "bin" / "python")
mcp_cfg = {
    "mcpServers": {
        "strix-ctf": {"command": py, "args": [str(home / "mcp_ctf_server.py")], "env": {"STRIX_HOME": str(home)}},
        "strix-kb": {"command": py, "args": [str(home / "mcp_kb_server.py")], "env": {"STRIX_HOME": str(home)}},
        "strix-tool-intel": {"command": py, "args": [str(home / "mcp_tool_intel_server.py")], "env": {"STRIX_HOME": str(home)}},
        "strix-live-intel": {"command": py, "args": [str(home / "mcp_live_intel_server.py")], "env": {"STRIX_HOME": str(home)}},
    }
}
(home / "config" / "mcp-config.json").write_text(json.dumps(mcp_cfg, indent=2) + "\n", encoding="utf-8")
PY
chmod 600 "$STRIX_HOME/config/mcp-config.json"

# Initialize default settings.json if absent
if [[ ! -f "$STRIX_HOME/config/settings.json" ]]; then
  STRIX_HOME="$STRIX_HOME" "$VENV_DIR/bin/python" -c "import sys; sys.path.insert(0, '$STRIX_HOME'); from ctf import save_strix_settings; save_strix_settings({})"
fi

# 4. Install portable `strix` (primary unified app) and `strix-ctf` shims into ~/.local/bin
echo "[4/5] Installing portable CLI launchers at $HOME/.local/bin/strix and strix-ctf ..."
chmod +x "$STRIX_HOME/bin/strix" "$STRIX_HOME/bin/strix-ctf" "$STRIX_HOME/start_strix.sh" "$STRIX_HOME/stop_strix.sh" "$STRIX_HOME/verify_install.sh" 2>/dev/null || true

cat > "$HOME/.local/bin/strix" <<EOF
#!/usr/bin/env bash
export STRIX_HOME="\${STRIX_HOME:-$STRIX_HOME}"
exec "$VENV_DIR/bin/python" "\$STRIX_HOME/strix_app.py" "\$@"
EOF
chmod +x "$HOME/.local/bin/strix"

cat > "$HOME/.local/bin/strix-ctf" <<EOF
#!/usr/bin/env bash
export STRIX_HOME="\${STRIX_HOME:-$STRIX_HOME}"
exec "$VENV_DIR/bin/python" "\$STRIX_HOME/bin/strix-ctf" "\$@"
EOF
chmod +x "$HOME/.local/bin/strix-ctf"

# 5. Audit existing installed host tools (informational only — does not bloat system packages)
echo "[5/5] Auditing existing host CTF tools:"
PRESENT=()
MISSING=()
for t in file strings xxd exiftool binwalk tshark readelf objdump nm gdb curl; do
  if command -v "$t" >/dev/null 2>&1; then
    PRESENT+=("$t")
  else
    MISSING+=("$t")
  fi
done
echo "      Installed (${#PRESENT[@]}): ${PRESENT[*]:-none}"
if [[ ${#MISSING[@]} -gt 0 ]]; then
  echo "      Optional missing (${#MISSING[@]}): ${MISSING[*]}"
  echo "      Note: Built-in pure-Python analyzers handle Crypto/RSA/XOR, Stego, Forensics, ELF triage & PCAP automatically."
fi

echo ""
echo "================================================================"
echo "  STRIX PHASE 4.9.2 INSTALL COMPLETE!"
echo "================================================================"
if [[ ":$PATH:" != *":$HOME/.local/bin:"* ]]; then
  echo "  Add ~/.local/bin to your PATH once:"
  echo "    echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.bashrc && source ~/.bashrc"
  echo ""
fi
echo "  Quick Start:"
echo "    1. Start STRIX interactive app:  strix"
echo "       Then type:                    Start CTF challenge"
echo "    2. Start Dashboard & Brain UI:   ./start_strix.sh"
echo "       - Web Dashboard:              http://127.0.0.1:9095/"
echo "       - Visual Brain (CTF mode):    http://127.0.0.1:9096/brain"
echo "       - AI Router (optional):       http://127.0.0.1:9092/status"
echo "    3. Run full health doctor:       ./verify_install.sh"
echo "    4. Run offline 6-CTF training:   strix practice"
echo "================================================================"
