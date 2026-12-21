#!/usr/bin/env bash
# ==============================================================================
# STRIX Phase 4.9 — Portable CTF Student Edition Installer
# ==============================================================================
# Safe, self-contained setup inside this repository folder.
# - Creates isolated Python virtual environment (.venv)
# - Installs lightweight dependencies (requirements.txt)
# - Prepares placeholder config/api_keys.env (never overwrites existing keys)
# - Installs `strix-ctf` CLI command into ~/.local/bin/strix-ctf
# - Checks optional Kali/Linux CTF helper tools
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export STRIX_HOME="${STRIX_HOME:-$SCRIPT_DIR}"

echo "================================================================"
echo "  STRIX Phase 4.9 — Portable CTF Student Edition Installer"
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

# 2. Create isolated virtualenv & install requirements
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

# 3. Prepare directories & placeholder config templates (never overwrite user keys!)
echo "[3/5] Preparing directories and placeholder configuration ..."
mkdir -p "$STRIX_HOME/logs" "$STRIX_HOME/ctf_projects" "$STRIX_HOME/config" "$HOME/.local/bin"

if [[ ! -f "$STRIX_HOME/config/api_keys.env" ]]; then
  cp "$STRIX_HOME/config/api_keys.env.example" "$STRIX_HOME/config/api_keys.env"
  chmod 600 "$STRIX_HOME/config/api_keys.env"
  echo "      Created $STRIX_HOME/config/api_keys.env (optional — add free API keys anytime)"
else
  echo "      Preserved existing $STRIX_HOME/config/api_keys.env"
fi

if [[ ! -f "$STRIX_HOME/config/cli-config.json" ]]; then
  cp "$STRIX_HOME/config/cli-config.example.json" "$STRIX_HOME/config/cli-config.json"
  chmod 600 "$STRIX_HOME/config/cli-config.json"
fi

# 4. Install portable `strix-ctf` launcher into ~/.local/bin
echo "[4/5] Installing portable CLI shim at $HOME/.local/bin/strix-ctf ..."
chmod +x "$STRIX_HOME/bin/strix-ctf" "$STRIX_HOME/start_strix.sh" "$STRIX_HOME/stop_strix.sh" "$STRIX_HOME/verify_install.sh" 2>/dev/null || true

cat > "$HOME/.local/bin/strix-ctf" <<EOF
#!/usr/bin/env bash
export STRIX_HOME="\${STRIX_HOME:-$STRIX_HOME}"
exec "$VENV_DIR/bin/python" "\$STRIX_HOME/bin/strix-ctf" "\$@"
EOF
chmod +x "$HOME/.local/bin/strix-ctf"

# 5. Audit optional Kali / Linux CTF tools (informational only — pure-Python fallbacks exist!)
echo "[5/5] Checking optional Linux/Kali CTF tools:"
PRESENT=()
MISSING=()
for t in file strings xxd exiftool binwalk tshark readelf objdump nm gdb curl nmap sqlmap ffuf steghide; do
  if command -v "$t" >/dev/null 2>&1; then
    PRESENT+=("$t")
  else
    MISSING+=("$t")
  fi
done
echo "      Installed (${#PRESENT[@]}): ${PRESENT[*]:-none}"
if [[ ${#MISSING[@]} -gt 0 ]]; then
  echo "      Optional missing (${#MISSING[@]}): ${MISSING[*]}"
  echo "      Tip: STRIX Phase 4.9 includes pure-Python fallbacks for Crypto, RSA, Stego, Forensics, ELF & PCAP."
  echo "           To install optional Kali tools on Debian/Ubuntu/Kali: sudo apt install -y binutils file exiftool binwalk tshark curl"
fi

echo ""
echo "================================================================"
echo "  INSTALL COMPLETE!"
echo "================================================================"
if [[ ":$PATH:" != *":$HOME/.local/bin:"* ]]; then
  echo "  Add ~/.local/bin to your PATH once:"
  echo "    echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.bashrc && source ~/.bashrc"
  echo ""
fi
echo "  Quick Start (works 100% offline — no API key required!):"
echo "    1. Run health check:      ./verify_install.sh"
echo "    2. Try 6 CTF challenges:  strix-ctf practice --verify"
echo "    3. Instant decode tool:   strix-ctf decode 'U1RSSVg='"
echo "    4. Start Web UI & Brain:  ./start_strix.sh"
echo "       - Dashboard UI:        http://127.0.0.1:9095"
echo "       - Visual Brain UI:     http://127.0.0.1:9096/brain"
echo "       - AI Router (optional):http://127.0.0.1:9092/status"
echo "================================================================"
