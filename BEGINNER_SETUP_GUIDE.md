# 🎓 STRIX Hybrid CTF V1 (`V1.0.0`) — Complete Beginner Setup Guide

This guide assumes you are installing **STRIX Hybrid CTF V1** (`Strix_Hybrid-CTF_V1`) on a brand-new Linux computer (or Windows **WSL2**) for the very first time. Follow each step in order — copy and paste the commands exactly as shown.

---

## Table of Contents

1. [Before You Begin (Checklist)](#1-before-you-begin-checklist)
2. [Step 1 — Download STRIX from GitHub](#step-1--download-strix-from-github)
3. [Step 2 — Run the Automated Installer](#step-2--run-the-automated-installer)
4. [Step 3 — Get a Free (or Paid) AI API Key](#step-3--get-a-free-or-paid-ai-api-key)
5. [Step 4 — Connect Your API Key to STRIX](#step-4--connect-your-api-key-to-strix)
6. [Step 5 — Verify Everything Is Green](#step-5--verify-everything-is-green)
7. [Step 6 — Open the Web Dashboards](#step-6--open-the-web-dashboards)
8. [Step 7 — Run Your First Authorized CTF Session](#step-7--run-your-first-authorized-ctf-session)
9. [Optional: Install Docker for Isolated Sandbox Scans](#optional-install-docker-for-isolated-sandbox-scans)
10. [Troubleshooting (Common Beginner Questions)](#troubleshooting-common-beginner-questions)
11. [How to Completely Uninstall STRIX Hybrid CTF V1](#how-to-completely-uninstall-strix-hybrid-ctf-v1)

---

## 1. Before You Begin (Checklist)

Open a terminal and check that you have:
- **64-bit Linux (`x86_64`)**: Kali Linux, Ubuntu, Debian, or Windows 11/10 with **WSL2 (Ubuntu/Kali)**.
- **Python 3.10 or newer**: run `python3 --version` to verify.
- **Git & curl**: run `git --version && curl --version`.
- **At least 1 GB free disk space** (allow 5+ GB if you also pull the optional Docker scan sandbox).

If `git`, `curl`, or `python3` is missing on Ubuntu/Debian/Kali:
```bash
sudo apt update && sudo apt install -y git curl python3 python3-venv python3-pip tmux
```

---

## Step 1 — Download STRIX from GitHub

Clone the public repository directly:

```bash
git clone https://github.com/Aabidak/Strix-CTF-V1.git
cd Strix-CTF-V1
```

---

## Step 2 — Run the Automated Installer

Make the helper scripts executable and run the installer:

```bash
chmod +x install.sh setup_keys.sh start_strix.sh stop_strix.sh verify_install.sh
./install.sh
```

### Which installer flags should I use?

| Your Situation | Exact Command to Run |
| :--- | :--- |
| **Standard Kali / Ubuntu desktop** (recommended) | `./install.sh` |
| **Quick install without Docker or optional extra Python libraries** | `./install.sh --skip-docker --skip-venvs` |
| **No `sudo` password / restricted machine** | `./install.sh --no-sudo --skip-docker --skip-venvs` |
| **Windows WSL2 without `systemd`** | `./install.sh --skip-systemd --skip-docker --skip-venvs` |

**How long does it take?**
- Usually **1–3 minutes** (downloading the verified `111 MB` native runtime `bin/strix.real` from [GitHub Release `v1.0.0`](https://github.com/Aabidak/Strix-CTF-V1/releases/tag/v1.0.0) and setting up `~/strix-ctf/.venv`).
- Do **not** close the terminal until you see `STRIX Hybrid CTF V1 (V1.0.0) installation complete!`.

**If you used `--skip-systemd` (or are on WSL2 without systemd)**, start STRIX manually now:
```bash
~/strix-ctf/start_strix.sh
```

*(Note: STRIX Hybrid CTF V1 installs into `~/strix-ctf/` on isolated ports `9192 / 9195 / 9196` and uses isolated `strix-ctf-*` systemd user units so it never collides with any separate Enterprise `~/.strix` installation.)*

---

## Step 3 — Get a Free (or Paid) AI API Key

STRIX works **100% offline** with zero keys for deterministic solving, Knowledge Base search (`33,755` docs), Dashboard, Visual Brain, and the `6`-challenge Practice Pack. Adding **even ONE API key** unlocks live AI reasoning, and adding 2–3 keys enables automatic failover if one provider hits a rate limit!

### Easy Free-Tier Providers (No Credit Card Required to Start)
1. **Groq (Very Fast):** Visit `https://console.groq.com/keys` → Sign in → Create API Key → starts with `gsk_...`
2. **Google Gemini:** Visit `https://aistudio.google.com/apikey` → Create API Key → starts with `AIza...`
3. **OpenRouter (Many Free Models):** Visit `https://openrouter.ai/keys` → Create Key → starts with `sk-or-v1-...`
4. **NVIDIA NIM:** Visit `https://build.nvidia.com/` → Get API Key → starts with `nvapi-...`

### Optional Paid / Local Providers
- **OpenAI:** `https://platform.openai.com/api-keys` → put this in **`OPENAI_DIRECT_API_KEY=`** (or `OPENAI_API_KEY=`; `./setup_keys.sh` maps both cleanly).
- **Anthropic Claude:** `https://console.anthropic.com/` → put this in `ANTHROPIC_API_KEY=`.
- **100% Local Ollama:** Set `OLLAMA_ENABLED=1` (`http://127.0.0.1:11434/v1`).

---

## Step 4 — Connect Your API Key to STRIX

Inside your cloned `Strix-CTF-V1` folder (or `~/strix-ctf/`):

```bash
# 1. Copy the template file
cp api_keys.env.example api_keys.env

# 2. Open it in nano (easy terminal editor)
nano api_keys.env
```

Paste your key right after the `=` sign (leave untouched `YOUR_*_HERE` lines alone — STRIX skips them automatically):

```env
GROQ_API_KEY=gsk_paste_your_key_here
GEMINI_API_KEY=AIza_paste_your_key_here
OPENROUTER_API_KEY=YOUR_OPENROUTER_API_KEY_HERE
NVIDIA_API_KEY=YOUR_NVIDIA_API_KEY_HERE
OPENAI_DIRECT_API_KEY=YOUR_OPENAI_API_KEY_HERE
```

Save and close `nano`:
- Press **`Ctrl + O`**, then **`Enter`** to save.
- Press **`Ctrl + X`** to exit.

Now apply your keys securely and reload the AI Router (`:9192`):

```bash
./setup_keys.sh
```

> **Security Note:** `setup_keys.sh` writes your keys atomically with strict `chmod 600` (owner-only read/write) to `~/strix-ctf/config/api_keys.env` and `~/strix-ctf/router_keys.env` and reloads the AI Router automatically. `api_keys.env` and `router_keys.env` are both in `.gitignore` so they are never committed to Git.

*(Prefer an interactive hidden-input menu from any folder? Run `sctf keys` anytime!)*

---

## Step 5 — Verify Everything Is Green

Run the built-in 16-check health checker:

```bash
~/strix-ctf/verify_install.sh
```

Expected output (`16 passed, 0 failed`):
```text
================================================================
  STRIX Hybrid CTF V1 (V1.0.0) [Strix_Hybrid-CTF_V1] — 16-Check Health Doctor
  STRIX_CTF_HOME: /home/<you>/strix-ctf
  Target Ports:   Router :9192 | Dashboard :9195 | Brain :9196
================================================================
  [PASS] API key file configured (...)
  [PASS] 1. Python & virtualenv runtime packages
  [PASS] 2. V1 identity, CLI launchers, HUD meter URL & bin/strix.real SHA-256
  [PASS] 3. Knowledge Base SQLite read-only (strix_kb.db >= 5,000 docs, mode=ro)
  ...
  [PASS] 15. Live HTTP services (:9192, :9195, :9196, UI/Designer/v8 & 401 fail-closed)
  [PASS] 16. Expanded Intelligence (TTPs/Techniques, Repos, Dual-DB KB, Graph, Reasoner, Evaluator)
================================================================
  RESULT: 16 passed, 0 failed
================================================================
```

---

## Step 6 — Open the Web Dashboards

Open your web browser (Chrome, Firefox, or Brave) and visit (`127.0.0.1` localhost only):

1. **CTF Control Center:** `http://127.0.0.1:9195/`
   - Switch between **11 themes** (10 dark themes + Daylight Clarity) from the theme menu.
   - Explore **Overview**, **Findings**, **Evidence Assurance**, **v8 Intelligence**, **Architecture Explorer**, and **Report Designer** (10 customizable PDF/DOCX/MD templates with recorded PoC evidence).
2. **Visual Brain Studio:** `http://127.0.0.1:9196/brain`
   - Switch between **18 interactive graph layouts** to watch live agents, MCP tools, and verification checks in real time.
3. **AI Router Health & Live Token Monitor:** `http://127.0.0.1:9192/health` · `http://127.0.0.1:9192/tokens/ui`

---

## Step 7 — Run Your First Authorized CTF Session

Open a **new terminal** (or reload your shell with `source ~/.bashrc` / `source ~/.zshrc`):

```bash
# Confirm the CLI commands are ready
strix --version
sctf --help
```

Try the built-in 6-challenge offline practice pack first (zero API keys required — finishes `6/6 VERIFIED`):

```bash
sctf practice
```

Then run your first authorized local practice lab session (for example, `http://127.0.0.1:8080`):

```bash
# Option A: Launch bare STRIX — when you type your scan prompt & press Enter,
# a Project Name popup creates ~/Desktop/Strix_Hybrid-CTF_V1/<PROJECT_NAME>/
strix   # (or: sctf)

# Option B: Launch directly with a session name & target
strix --session College_CTF_2026 --target http://127.0.0.1:8080 --auth-mode lab

# Option C: Resume a prior scan (auto-restores bound Desktop project & all 5 CTF MCP servers)
sctf -r <RUN_NAME>
```

> **Tip:** Launching `strix -t <URL>` interactively without `--session` asks for your Project Name directly in the terminal before starting, so every interactive run organizes its findings cleanly inside `~/Desktop/Strix_Hybrid-CTF_V1/<PROJECT_NAME>/`. Resuming later with `sctf -r <RUN_NAME>` automatically reconnects that bound Desktop project folder and all `5` CTF MCP servers.

While running:
- The embedded **STRIX AI METER** at the top of your terminal shows **exact** live tokens, speed (`tok/s`), cache %, requests, and active model from `:9192`.
- Press **`F2`** to open floating **Settings** or **`F9`** to **Pause / Resume** (`0` tokens burned while paused).
- When finished, check your organized reports inside **`~/Desktop/Strix_Hybrid-CTF_V1/<SESSION_NAME>/`** — grouped into `01_Summary_Reports/` (`Session_Summary.md`, `Session_Report.html`, `Session_Report.pdf`), `02_Challenge_Writeups/` (`Solved_Verified/`, `Candidate_Flags/`, `Unsolved_Or_In_Progress/`, `By_Category/`), `03_Notes_And_Raw_Findings/`, `04_Enterprise_Audit_Exports/`, `evidence/`, and `Logs/`!

---

## Optional: Install Docker for Isolated Sandbox Scans

The Dashboard, Visual Brain, Report Designer, Knowledge Base, AI Router, and Python CTF solvers all work **without Docker**. If you also want isolated container tool sandboxing:

```bash
sudo apt update && sudo apt install -y docker.io
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
# Log out and log back in (or run: newgrp docker)
docker pull ghcr.io/usestrix/strix-sandbox:1.4.2
```

---

## Troubleshooting (Common Beginner Questions)

### 1. `strix: command not found` or `sctf: command not found`
Reload your shell config or call STRIX with its full path:
```bash
export PATH="$HOME/strix-ctf/bin:$HOME/.local/bin:$PATH"
strix --version
```

### 2. Dashboard (`:9195`) or Router (`:9192`) shows `HTTP 000`
Check if services are running:
```bash
# On standard Linux (systemd):
systemctl --user status strix-ctf-router strix-ctf-dashboard
systemctl --user restart strix-ctf-router strix-ctf-dashboard

# On WSL2 / non-systemd Linux:
~/strix-ctf/stop_strix.sh && ~/strix-ctf/start_strix.sh
```
Inspect logs to see the exact error:
```bash
tail -n 40 ~/strix-ctf/logs/*.log 2>/dev/null || journalctl --user -u strix-ctf-dashboard -n 40
```

### 3. PDF Export shows a WeasyPrint system-library warning
Install the Pango/Cairo system libraries once:
```bash
sudo apt install -y libpango-1.0-0 libharfbuzz0b libpangoft2-1.0-0 libcairo2 libgdk-pixbuf-2.0-0
```

### 4. Port `9192`, `9195`, or `9196` is already in use
Run STRIX Hybrid CTF V1 on custom ports (or auto-select free ports):
```bash
STRIX_AUTO_PORT=1 ~/strix-ctf/start_strix.sh
# Or specify explicit custom ports:
STRIX_CTF_ROUTER_PORT=19192 STRIX_CTF_DASHBOARD_PORT=19195 STRIX_CTF_BRAIN_PORT=19196 ~/strix-ctf/start_strix.sh
```

### 5. Router says "No upstream providers configured"
Add at least one key to `api_keys.env` (see [Step 4](#step-4--connect-your-api-key-to-strix)) and run `./setup_keys.sh` (or `sctf keys`).

### 6. Optional Deep Analytical Libraries (DuckDB / Tree-Sitter / Z3)
```bash
~/strix-ctf/.venv/bin/pip install -r ~/strix-ctf/requirements-v82-core.txt
```

---

## How to Completely Uninstall STRIX Hybrid CTF V1

*(Leaves any separate `~/.strix` Enterprise installation and Desktop writeups completely untouched.)*

```bash
systemctl --user disable --now strix-ctf-router strix-ctf-dashboard strix-ctf-visual-brain 2>/dev/null || true
~/strix-ctf/stop_strix.sh 2>/dev/null || true
rm -f ~/.config/systemd/user/strix-ctf-*.service
systemctl --user daemon-reload 2>/dev/null || true
rm -f ~/.local/bin/sctf
rm -rf ~/strix-ctf
```
