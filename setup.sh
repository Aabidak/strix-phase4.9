#!/usr/bin/env bash
# ==============================================================================
# STRIX Hybrid CTF V1 (V1.0.0) — One-Time Permanent Setup Script
# ==============================================================================
# Usage:  ./setup.sh
#
# What it does (safe, idempotent, beginner-friendly):
#   1. Checks/installs base OS tools (git, python3, python3-venv, pip, curl, tmux)
#   2. Creates isolated .venv & installs requirements.txt
#   3. Ensures native bin/strix.real is present & SHA-256 verified (downloads from
#      GitHub Release v1.0.0 automatically if missing)
#   4. Creates runtime dirs & placeholder config files (chmod 600, never overwrites)
#   5. Permanently installs `sctf` into ~/.local/bin (adds to ~/.bashrc & ~/.zshrc)
#      without ever touching an existing Enterprise ~/.strix installation
#   6. Starts local services (:9192 / :9195 / :9196) & prints the 3 daily commands
# ==============================================================================
set -euo pipefail

STRIX_CTF_HOME="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export STRIX_CTF_HOME
export STRIX_HOME="$STRIX_CTF_HOME"

EXPECTED_REAL_SHA="4d1c8f24e191098c3c575fea34cea663cae3b6c557823927161e89cd0ef483e8"
RELEASE_BIN_URL="https://github.com/Aabidak/Strix-CTF-V1/releases/download/v1.0.0/strix-linux-x86_64.real"

echo "================================================================"
echo "  STRIX Hybrid CTF V1 (V1.0.0) — One-Time Permanent Setup"
echo "  Install directory: $STRIX_CTF_HOME"
echo "================================================================"

# 1. OS prerequisites (only invokes apt-get if something is actually missing)
need_apt=0
for bin_name in git python3 curl tmux; do
  if ! command -v "$bin_name" >/dev/null 2>&1; then
    need_apt=1
    break
  fi
done
if ! python3 -m venv --help >/dev/null 2>&1; then
  need_apt=1
fi
if [[ "$need_apt" -eq 1 ]]; then
  echo "[1/6] Installing missing prerequisites (git, python3-venv, python3-pip, curl, tmux)..."
  if command -v apt-get >/dev/null 2>&1; then
    sudo apt-get update
    sudo apt-get install -y git python3 python3-venv python3-pip curl tmux
  else
    echo "[ERROR] Please install git, python3 (with venv & pip), curl, and tmux, then re-run ./setup.sh" >&2
    exit 1
  fi
else
  echo "[1/6] Prerequisites OK (git, python3-venv, curl, tmux)."
fi

# 2. Isolated Python virtual environment & dependencies
if [[ ! -x "$STRIX_CTF_HOME/.venv/bin/python" ]]; then
  echo "[2/6] Creating isolated Python .venv..."
  python3 -m venv --system-site-packages "$STRIX_CTF_HOME/.venv"
else
  echo "[2/6] Existing .venv found."
fi
if [[ -f "$STRIX_CTF_HOME/requirements.txt" ]]; then
  echo "      Installing Python requirements (quiet)..."
  "$STRIX_CTF_HOME/.venv/bin/pip" install -q -r "$STRIX_CTF_HOME/requirements.txt" || {
    echo "[WARN] pip install returned non-zero; continuing with system-site-packages."
  }
fi

# 3. Verify or download native runtime binary (bin/strix.real)
REAL_BIN="$STRIX_CTF_HOME/bin/strix.real"
_sha256_of() { sha256sum "$1" | awk '{print $1}'; }
if [[ -f "$REAL_BIN" && "$(_sha256_of "$REAL_BIN")" == "$EXPECTED_REAL_SHA" ]]; then
  echo "[3/6] Native runtime bin/strix.real verified (SHA-256 OK)."
else
  echo "[3/6] Downloading native runtime bin/strix.real from GitHub Release v1.0.0..."
  tmp_bin="$(mktemp "$STRIX_CTF_HOME/bin/.strix.real.tmp.XXXXXX")"
  if curl -fL --progress-bar "$RELEASE_BIN_URL" -o "$tmp_bin"; then
    got_sha="$(_sha256_of "$tmp_bin")"
    if [[ "$got_sha" != "$EXPECTED_REAL_SHA" ]]; then
      rm -f "$tmp_bin"
      echo "[ERROR] Downloaded binary SHA-256 mismatch! Got $got_sha, expected $EXPECTED_REAL_SHA" >&2
      exit 1
    fi
    chmod 0755 "$tmp_bin"
    mv "$tmp_bin" "$REAL_BIN"
    echo "      Native runtime verified and installed (SHA-256 OK)."
  else
    rm -f "$tmp_bin"
    echo "[WARN] Could not download bin/strix.real right now (offline?). Place it at bin/strix.real later."
  fi
fi

# 4. Runtime directories & non-destructive 0600 configs
echo "[4/6] Preparing folders & private config templates (never overwrites existing keys)..."
mkdir -p "$STRIX_CTF_HOME"/{run,logs,strix_runs,sessions,ctf_projects}
for pair in \
  "config/api_keys.env.example:config/api_keys.env" \
  "config/cli-config.example.json:config/cli-config.json" \
  "config/providers.example.json:config/providers.json"; do
  src="${pair%%:*}"
  dst="${pair##*:}"
  if [[ ! -f "$STRIX_CTF_HOME/$dst" && -f "$STRIX_CTF_HOME/$src" ]]; then
    cp "$STRIX_CTF_HOME/$src" "$STRIX_CTF_HOME/$dst"
    chmod 0600 "$STRIX_CTF_HOME/$dst"
  fi
done
for priv in config/api_keys.env config/cli-config.json config/cli-config.private.json config/providers.json; do
  [[ -f "$STRIX_CTF_HOME/$priv" ]] && chmod 0600 "$STRIX_CTF_HOME/$priv"
done
chmod 0755 \
  "$STRIX_CTF_HOME/bin/strix" \
  "$STRIX_CTF_HOME/bin/strix-ctf" \
  "$STRIX_CTF_HOME/bin/sctf" \
  "$STRIX_CTF_HOME/scripts/manage_keys.py" \
  "$STRIX_CTF_HOME/start_strix_ctf.sh" \
  "$STRIX_CTF_HOME/stop_strix_ctf.sh" \
  "$STRIX_CTF_HOME/verify_install.sh" \
  "$STRIX_CTF_HOME/setup.sh"

# 5. Permanent global command installation (`sctf` + collision-safe `strix-ctf`)
echo "[5/6] Installing permanent command 'sctf' in ~/.local/bin..."
mkdir -p "$HOME/.local/bin"
ln -sf "$STRIX_CTF_HOME/bin/sctf" "$HOME/.local/bin/sctf"

existing_strix_ctf="$(command -v strix-ctf 2>/dev/null || true)"
if [[ -z "$existing_strix_ctf" ]]; then
  ln -sf "$STRIX_CTF_HOME/bin/sctf" "$HOME/.local/bin/strix-ctf"
  echo "      Also linked ~/.local/bin/strix-ctf -> bin/sctf"
elif [[ "$existing_strix_ctf" == "$HOME/.local/bin/strix-ctf" ]]; then
  target_real="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$existing_strix_ctf" 2>/dev/null || true)"
  if [[ "$target_real" == "$STRIX_CTF_HOME"* ]]; then
    ln -sf "$STRIX_CTF_HOME/bin/sctf" "$HOME/.local/bin/strix-ctf"
  fi
else
  echo "      Skipped 'strix-ctf' alias (already owned by $existing_strix_ctf; left untouched)."
fi

PATH_LINE='export PATH="$HOME/.local/bin:$PATH"'
for rc in "$HOME/.bashrc" "$HOME/.zshrc"; do
  if [[ -f "$rc" ]] && ! grep -qF '$HOME/.local/bin' "$rc"; then
    printf '\n# Added by STRIX Hybrid CTF V1 setup.sh\n%s\n' "$PATH_LINE" >> "$rc"
    echo "      Added ~/.local/bin to PATH in $rc"
  fi
done
if [[ ! -f "$HOME/.bashrc" ]]; then
  printf '# Added by STRIX Hybrid CTF V1 setup.sh\n%s\n' "$PATH_LINE" > "$HOME/.bashrc"
fi

# 6. Start background services
echo "[6/6] Starting STRIX Hybrid CTF background services..."
bash "$STRIX_CTF_HOME/start_strix_ctf.sh"

cat <<'EOF'

================================================================
  SETUP COMPLETE — YOU ONLY NEED 3 COMMANDS FROM NOW ON!
================================================================
  1. Configure API key (optional; offline works too):
       sctf keys

  2. Start STRIX Hybrid CTF from ANY folder:
       sctf

  3. View live Dashboard & Visual Brain URLs:
       sctf ui

  (If 'sctf' says command not found in this tab, run: source ~/.bashrc)
  Stop anytime:  sctf stop   |   Health check:  sctf doctor
================================================================
EOF
