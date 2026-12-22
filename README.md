<div align="center">

# 🦉 STRIX Hybrid CTF V1 (`V1.0.0`) — Autonomous CTF & Security Intelligence Platform

[![Release](https://img.shields.io/badge/Release-STRIX%20Hybrid%20CTF%20V1.0.0-38BDF8?style=for-the-badge)](#whats-inside-strix-hybrid-ctf-v1-v100)
[![Setup](https://img.shields.io/badge/Setup-5--Minute%20Beginner%20Guide-10B981?style=for-the-badge)](#beginner-quick-start-5-minutes)
[![Knowledge](https://img.shields.io/badge/Curated%20KBs-33%2C755%20Offline%20Docs-06B6D4?style=for-the-badge)](#whats-inside-strix-hybrid-ctf-v1-v100)
[![UI](https://img.shields.io/badge/Dashboard%20UI-11%20Themes%20%7C%2018--Layout%20Brain-8B5CF6?style=for-the-badge)](#step-5--open-the-dashboards--run-your-first-scan)
[![Tests](https://img.shields.io/badge/Regression-205%2F205%20PASS-22C55E?style=for-the-badge)](#whats-inside-strix-hybrid-ctf-v1-v100)

> **New here?** Read the step-by-step **[Beginner Setup Guide](BEGINNER_SETUP_GUIDE.md)**, the complete **[A-to-Z Commands & Flags Reference](COMMANDS_A_TO_Z.md)**, **[Authorized Use Policy](AUTHORIZED_USE.md)**, or follow the **5-Minute Quick Start** right below. Everything installs cleanly into `~/strix-ctf/` — zero hardcoded paths, **100% offline-capable**, and works with **free or paid AI API keys**.

</div>

---

## 👋 What Is STRIX Hybrid CTF V1?

**STRIX Hybrid CTF V1** (`V1.0.0` · Technical ID: `Strix_Hybrid-CTF_V1`) is an all-in-one, local-first AI-powered **Capture-The-Flag (CTF) and cybersecurity training platform** designed for **students, beginners, university cyber clubs, and authorized lab assessments**.

Think of it as four pieces working together automatically on your laptop:
1. **AI Model Router (`:9192`)** — Connects STRIX to your AI API key(s) (Groq, Google Gemini, OpenRouter, NVIDIA NIM, OpenAI, Anthropic, or local Ollama) across `14` provider adapters with automatic fallback and live token metering.
2. **STRIX CLI (`strix` / `sctf`)** — Native interactive terminal UI with embedded **STRIX AI METER**, automatic skill selection, `6`-challenge offline practice pack (`sctf practice`), and independent verification (`proposer != verifier`).
3. **CTF Control Center & Report Designer (`:9195`)** — A browser dashboard (`11` themes, `6` Architecture Explorer modes, `10` PDF/DOCX/MD report templates, PoC viewer, Evidence Assurance, v8 Intelligence, and standby-safe Documentation Studio).
4. **Visual Brain Studio (`:9196/brain`)** — A real-time `60 FPS` visual graph (`18` interactive layouts) showing live agents, MCP tools, methodologies, and verification checks.

> ⚠️ **Authorized Use Only:** Only run STRIX Hybrid CTF V1 against local labs (`http://127.0.0.1:8080`), approved CTF platforms, local artifacts, or systems where you have explicit written permission. See [AUTHORIZED_USE.md](AUTHORIZED_USE.md).

---

## 💻 What You Need Before Starting

| Requirement | Minimum | Recommended |
| :--- | :--- | :--- |
| **Operating System** | Linux (`x86_64`) — Kali, Ubuntu, Debian, or Windows WSL2 | Kali Linux or Ubuntu 22.04 / 24.04 |
| **Python** | Python `3.10+` (`python3-venv`, `python3-pip`) | Python `3.11` – `3.14` |
| **RAM** | `2 GB` free | `4–8 GB+` free |
| **Free Disk Space** | `500 MB` – `1 GB` | `5 GB+` (incl. optional Docker sandbox) |
| **AI API Key** | **Optional** (offline deterministic mode works with 0 keys!) | 1–2 free-tier keys (Groq, Gemini, NVIDIA NIM, OpenRouter) |
| **Docker** *(Optional)* | Not required for Dashboard / Visual Brain / KB / Offline Solvers | Needed for isolated container CLI scans |

---

## 🚀 Beginner Quick Start (5 Minutes)

### Step 1 — Download (Clone) STRIX from GitHub

Open your Linux terminal and run:

```bash
git clone https://github.com/Aabidak/Strix-CTF-V1.git
cd Strix-CTF-V1
```

*(Need help installing `git` or cloning? See [Beginner Setup Guide](BEGINNER_SETUP_GUIDE.md#step-1--download-strix-from-github).)*

---

### Step 2 — Run the One-Command Installer

```bash
chmod +x install.sh setup_keys.sh start_strix.sh stop_strix.sh verify_install.sh
./install.sh
```

**What `./install.sh` automatically does for you:**
- Installs required OS libraries & Python virtual environment (`~/strix-ctf/.venv` with `venv` alias).
- Downloads & SHA-256-verifies the native CLI binary (`bin/strix.real` from [GitHub Release `v1.0.0`](https://github.com/Aabidak/Strix-CTF-V1/releases/tag/v1.0.0)) and verifies the Dual CTF Knowledge Base (`33,755` offline docs).
- Updates MCP server configs and skill registries to match **your** username and home directory.
- Installs global commands (`strix`, `strix-ctf`, `sctf`) and adds them to your terminal `PATH`.
- Sets up and starts isolated background services (`systemd --user`: `strix-ctf-router`, `strix-ctf-dashboard`, `strix-ctf-visual-brain`).

> **Fast / Minimal Install Tip (no `sudo` or no Docker):**
> ```bash
> ./install.sh --no-sudo --skip-docker --skip-venvs
> ```
> **On WSL2 or Linux without `systemd`:**
> ```bash
> ./install.sh --skip-systemd
> ~/strix-ctf/start_strix.sh
> ```

---

### Step 3 — Add At Least One AI API Key

STRIX ships with **zero hardcoded keys** for your safety. You only need **one** key to unlock live AI reasoning (free keys from **Groq**, **Google Gemini**, **OpenRouter**, or **NVIDIA NIM** work great — or skip this step for 100% offline mode!):

```bash
# 1. Make your personal copy of the key template
cp api_keys.env.example api_keys.env

# 2. Open it in a text editor and paste your key(s) after the '=' sign
nano api_keys.env
```

Example inside `api_keys.env` (leave unused `YOUR_*_HERE` lines as-is — STRIX automatically skips them):
```env
GROQ_API_KEY=gsk_your_real_key_here
GEMINI_API_KEY=AIza_your_real_key_here
NVIDIA_API_KEY=nvapi_your_real_key_here
OPENAI_DIRECT_API_KEY=YOUR_OPENAI_KEY_HERE
```

Save (`Ctrl+O`, `Enter`, `Ctrl+X`), then apply your keys and reload the router:

```bash
./setup_keys.sh
```

*(Prefer an interactive hidden-input menu from any folder? Run `sctf keys`!)*

---

### Step 4 — Confirm Everything Works (`verify_install.sh`)

Run the built-in 16-check doctor script:

```bash
~/strix-ctf/verify_install.sh
```

You should see **`[PASS]`** for every core component (`16 passed, 0 failed`):
- Native CLI binary (`~/strix-ctf/bin/strix.real`, SHA-256 verified) & HUD meter URL (`:9192`, never `:9092`)
- Dual CTF Knowledge Base (`strix_kb.db` + `strix_ctf_expanded_kb.db` — `33,755` offline docs)
- `324` specialists, `41` independent verifiers, `2,040` skills, `1,020` methodologies, `60` playbooks, `315` tools, `108` verification strategies
- Inline offline workspace & `6/6 VERIFIED` Practice Pack
- AI Model Router (`http://127.0.0.1:9192/health` → `HTTP 200`)
- CTF Control Center (`http://127.0.0.1:9195/` → `HTTP 200`)
- Report Designer Templates (`http://127.0.0.1:9195/api/docs/designer/templates?thumbnails=false` → `HTTP 200`)
- v8 Intelligence Overview (`http://127.0.0.1:9195/api/v8/intelligence/overview` → `HTTP 200`)
- Private Evidence Fail-Closed Gate (`http://127.0.0.1:9195/api/admin/ctf/private-evidence?reveal=1` → `HTTP 401`)
- Visual Brain Studio (`http://127.0.0.1:9196/brain` → `HTTP 200`) & JS bundle

---

### Step 5 — Open the Dashboards & Run Your First Scan

Open these links in your browser (`127.0.0.1` localhost only):

| Interface | URL | What You Can Do There |
| :--- | :--- | :--- |
| **CTF Control Center** | `http://127.0.0.1:9195/` | View sessions, findings, PoCs, switch across `11` UI themes, inspect v8 Intelligence & Architecture Explorer |
| **Report Designer Studio** | `http://127.0.0.1:9195/` → **Report Designer** tab | Customize & export PDF/DOCX/Markdown reports across `10` templates with recorded PoCs |
| **Visual Brain Studio** | `http://127.0.0.1:9196/brain` | Watch live agent reasoning, MCP tool calls & swimlanes across `18` visual layouts |
| **AI Router Health & Tokens** | `http://127.0.0.1:9192/health` · `/tokens/ui` | Check active AI providers, latency, fallback status & live token usage |

Open a **new terminal** (or run `source ~/.bashrc` / `source ~/.zshrc`) and verify the CLI:

```bash
strix --version
# Or use the collision-safe global launcher from any folder:
sctf --help
```

Run your first authorized CTF session or local practice scan (for example, a local web lab on port `8080`):

```bash
# Option A: Launch bare STRIX — type your scan prompt & press Enter,
# and a Project Name popup creates ~/Desktop/Strix_Hybrid-CTF_V1/<PROJECT_NAME>/
strix   # (or: sctf)

# Option B: Pass a session name directly with a target
strix --session College_CTF_2026 --target http://127.0.0.1:8080 --auth-mode lab

# Option C: Try the built-in 6-challenge offline practice pack (zero API keys needed!)
sctf practice

# Option D: Resume a prior scan (auto-restores bound Desktop project & all 5 CTF MCP servers)
sctf -r <RUN_NAME>
```

> **Automatic Project Folder Setup:** When you run bare `strix` (or `sctf`), the native STRIX engine opens right away. As soon as you type your scan prompt and press **Enter**, STRIX pauses briefly, pops up a **`STRIX PROJECT SETUP`** prompt asking **`Enter Project Name`**, creates `~/Desktop/Strix_Hybrid-CTF_V1/<PROJECT_NAME>/`, and resumes automatically — saving every finding, note, log, HTML/PDF report, and manifest inside that folder. Targeted interactive runs (`strix -t <url>` without `--session`) prompt for the project name in your terminal before launching.

> **Tip — `Mount working directory?` prompt:** Launching from `~` automatically anchors your workspace to `~/strix-ctf/ctf_workspace/` (with `strix_runs` symlinked) so your full home folder isn't exposed. If prompted inside another directory, choose **`Skip`** unless you are inside a small dedicated challenge folder.

Finished Markdown, HTML, PDF reports & SHA-256 evidence manifests are automatically organized into clean grouped folders on your Desktop:

```text
~/Desktop/Strix_Hybrid-CTF_V1/
└── <SESSION_NAME>/
    ├── 01_Summary_Reports/
    │   ├── Session_Summary.md
    │   ├── Session_Report.html
    │   └── Session_Report.pdf
    ├── 02_Challenge_Writeups/
    │   ├── Solved_Verified/
    │   ├── Candidate_Flags/
    │   ├── Unsolved_Or_In_Progress/
    │   └── By_Category/<Category>/
    ├── 03_Notes_And_Raw_Findings/
    ├── 04_Enterprise_Audit_Exports/
    ├── evidence/
    │   ├── Evidence_Manifest.json
    │   └── verification_ledger.jsonl
    └── Logs/
```

---

## ✨ What's Inside STRIX Hybrid CTF V1 (`V1.0.0`)

| Component | Verified Count | Purpose |
| :--- | :--- | :--- |
| **Specialist Agent Profiles** | **324** across **13 divisions** | Web/API, Crypto, Forensics, Stego, RE, Pwn, Network, OSINT, Cloud, Math/Misc, Orchestration, Writeups, Independent Verification |
| **Independent Verifiers & Strategies** | **41** verifiers (`32` dedicated) · **108** strategies | Strict `proposer != verifier` anti-self-approval (`7` states: `SOLVED_VERIFIED`, `CANDIDATE`, `INCONCLUSIVE`, `PARTIAL`, `INVALID`, `BLOCKED`, `INTERRUPTED`) |
| **Offline Curated Knowledge Base** | **33,755** documents | `9,425` core (`knowledge-base/strix_kb.db`) + `24,330` CTF docs (`knowledge-base/strix_ctf_expanded_kb.db`), read-only SQLite FTS5 |
| **Skills / Methodologies / Playbooks** | **2,040** skills · **1,020** methods · **60** playbooks · **120** patterns | Auto-selected per challenge type and difficulty (`Beginner` → `Titan`) |
| **Tool Intelligence Catalog** | **315** across **5 packs** | `core`, `crypto-math`, `re-pwn`, `forensics-stego`, `network-web` |
| **Mounted CTF MCP Servers** | **5** servers (`46/82` permitted tools) | `strix-knowledge-base`, `strix-tool-intelligence`, `strix-live-intelligence`, `strix-ctf-intelligence-node`, `strix-ctf-top100` |
| **LLM Provider Adapters** | **14** providers (default `:9192`) | Groq, Gemini, NVIDIA NIM, OpenRouter, OpenAI, Anthropic, DeepSeek, Mistral, Cerebras, Together, Fireworks, Hugging Face, Custom OpenAI, Ollama |
| **Dashboard & Visual Brain** | `11` themes · `6` Explorer views · `10` report templates · `18` Brain layouts | Live telemetry, standby-safe Documentation Studio, and `60 FPS` graph |
| **Automated Regression Suite** | **205 / 205** passing tests | Functional, isolation, security, MCP, reporting & HUD verification |

---

## 🛠️ Everyday Commands & Troubleshooting

| What You Want to Do | Command |
| :--- | :--- |
| Check if all services & components are healthy | `~/strix-ctf/verify_install.sh` *(or `sctf doctor`)* |
| Start services (`systemd --user`) | `systemctl --user start strix-ctf-router strix-ctf-dashboard strix-ctf-visual-brain` |
| Restart after editing `api_keys.env` | `./setup_keys.sh` *(or `sctf keys`)* |
| Start services manually (WSL2 / no systemd) | `~/strix-ctf/start_strix.sh` *(or `sctf ui`)* |
| Stop services cleanly | `~/strix-ctf/stop_strix.sh` *(or `sctf stop`)* |
| Run 6-challenge offline practice pack | `sctf practice` |
| View live token usage in terminal | `sctf tokens` *(Web UI: `http://127.0.0.1:9192/tokens/ui`)* |
| View live logs | `tail -f ~/strix-ctf/logs/*.log` or `journalctl --user -u strix-ctf-dashboard -f` |
| Run automated self-tests | `cd ~/strix-ctf && .venv/bin/python -m pytest -q` |

For detailed beginner walkthroughs (getting free API keys, Docker permissions, WSL2 tips, and common error fixes), see **[BEGINNER_SETUP_GUIDE.md](BEGINNER_SETUP_GUIDE.md)**. For every CLI subcommand, flag, keyboard shortcut, HTTP endpoint, and environment variable, see **[COMMANDS_A_TO_Z.md](COMMANDS_A_TO_Z.md)** (also mirrored at [CTF_COMMANDS_A_TO_Z.md](CTF_COMMANDS_A_TO_Z.md)).
