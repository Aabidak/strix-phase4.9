# STRIX Hybrid CTF V1 (`V1.0.0`)

**Technical ID:** `Strix_Hybrid-CTF_V1` · **Release:** `V1.0.0` · **License & Scope:** Educational & Authorized CTF Use Only ([AUTHORIZED_USE.md](AUTHORIZED_USE.md))

![Version](https://img.shields.io/badge/version-V1.0.0-10b981)
![Mode](https://img.shields.io/badge/mode-Offline%20%2B%2014%20LLM%20Providers-38bdf8)
![KB](https://img.shields.io/badge/offline%20KB-33%2C755%20docs-6366f1)
![Tests](https://img.shields.io/badge/regression-205%2F205%20PASS-22c55e)
![Use](https://img.shields.io/badge/use-Authorized%20CTF%20%26%20Education-f59e0b)

Welcome! **STRIX Hybrid CTF V1** is a complete, lightweight, student-friendly AI-powered Capture-The-Flag (CTF) workstation designed for **beginners, cybersecurity students, university cyber clubs, and competitive CTF players**.

Whether it is your **very first CTF challenge** or a multi-hour weekend competition, STRIX Hybrid CTF V1 helps you:
- Understand **what kind of challenge** you are looking at (Web, Crypto, Forensics, Stego, Reverse Engineering, Pwn, Network, OSINT, Cloud, Math, AI Security).
- Pick the right **skills, methodologies, and specialist agents** automatically.
- Search a **33,755-document offline security knowledge base** — even with **no internet and zero paid API keys**.
- Verify candidate flags strictly using **independent verification** (`proposer != verifier`) so fake or hallucinated flags are never silently marked as solved.
- Watch everything happen live inside a modern **Web Dashboard** and **60 FPS Visual Brain** in your browser.
- Automatically export clean, step-by-step **Markdown, HTML, and PDF study writeups** to your Desktop so you actually **learn** from every challenge.

---

## 60-Second Beginner Quick Start (Only 3 Commands!)

No confusing manual steps — one script sets up Python, `.venv`, the verified native runtime binary (`bin/strix.real`), folders, config templates (`chmod 600`), your permanent `sctf` command, and local services:

```bash
# 1. One-time permanent setup (installs everything & starts services)
git clone https://github.com/Aabidak/Strix-CTF-V1.git ~/strix-ctf && cd ~/strix-ctf && ./setup.sh

# 2. Configure your API key (optional — free Gemini / Groq / NVIDIA NIM, or offline!)
sctf keys

# 3. Run STRIX Hybrid CTF from ANY folder!
sctf
```

> **Quick Daily Commands:** `sctf` (start session) · `sctf keys` (manage keys) · `sctf ui` (Dashboard & Visual Brain URLs) · `sctf stop` (stop services) · `sctf doctor` (16-check health test) · `sctf --help` (beginner cheat sheet)

---

## Table of Contents

1. [What Is Inside (Complete Verified Inventory)](#1-what-is-inside-complete-verified-inventory)
2. [How It Works (Architecture & Workflow Diagrams)](#2-how-it-works-architecture--workflow-diagrams)
3. [Requirements](#3-requirements)
4. [Manual Step-by-Step Setup (Optional Alternative to `./setup.sh`)](#4-step-by-step-installation-beginner-friendly)
5. [Verify Your Installation (16-Check Health Doctor)](#5-verify-your-installation-16-check-health-doctor)
6. [Configuring API Keys & LLMs (All 14 Providers)](#6-configuring-api-keys--llms-all-14-providers)
7. [Starting, Opening & Stopping Services](#7-starting-opening--stopping-services)
8. [How to Use It — A-to-Z Beginner Walkthrough](#8-how-to-use-it--a-to-z-beginner-walkthrough)
9. [Complete CLI Commands & Flags Reference](#9-complete-cli-commands--flags-reference)
10. [Dashboard, Visual Brain & Report Designer Tour](#10-dashboard-visual-brain--report-designer-tour)
11. [Where Your Session Writeups & Evidence Are Saved](#11-where-your-session-writeups--evidence-are-saved)
12. [Understanding the 7 Verification States (Anti-Hallucination)](#12-understanding-the-7-verification-states-anti-hallucination)
13. [Repository Structure Map](#13-repository-structure-map)
14. [Troubleshooting FAQ (Common Beginner Issues)](#14-troubleshooting-faq-common-beginner-issues)
15. [Security, Privacy & Authorized Use Rules](#15-security-privacy--authorized-use-rules)

---

## 1. What Is Inside (Complete Verified Inventory)

Every number below comes directly from the V1.0.0 codebase registries and verified offline SQLite databases:

| Component | Exact Count | What It Means for You as a Student |
|---|---|---|
| **Specialist Agent Profiles** | **324** across **13 divisions** | Domain experts split into `109` Deep Reasoning, `142` Balanced, and `73` Fast profiles (Web/API `40`, Crypto `34`, Forensics `34`, Independent Verification `32`, RE `30`, Orchestration `24`, Pwn `24`, Stego `20`, Network `20`, Math/Misc `20`, Cloud `16`, OSINT `15`, Educational Writeups `15`). |
| **Independent Verifiers** | **41** (`32` dedicated division) | Enforces **anti-self-approval**: the agent proposing a flag can **never** approve its own flag. |
| **Verification Strategies** | **108** | Structured mathematical, signature, schema, hash, and evidence checks. |
| **Offline Curated Knowledge Base** | **33,755** documents | `9,425` core security docs (`knowledge-base/strix_kb.db`) + `24,330` CTF docs (`knowledge-base/strix_ctf_expanded_kb.db`) searchable instantly via read-only SQLite FTS5. |
| **CTF Agentic Skills** | **2,040** across **15 categories** | `136` unique skills per category (`web_security`, `api_security`, `cryptography`, `reverse_engineering`, `binary_analysis`, `digital_forensics`, `steganography`, `network_forensics`, `osint`, `ai_security`, `cloud_security`, `container_security`, `programming`, `mathematics`, `miscellaneous`). Difficulty split: `529` Beginner · `672` Intermediate · `505` Advanced · `250` Expert · `72` Insane · `12` Titan. |
| **Analysis Methodologies** | **1,020** (`68` per category) | Step-by-step investigation blueprints mapped directly to challenge types. |
| **Educational Playbooks** | **60** | Guided learning tracks tailored to common CTF problem families. |
| **Auto-Classification Patterns** | **120** | Automatically detects what category a file, URL, or prompt belongs to. |
| **Tool Intelligence Catalog** | **315** across **5 packs** | `63` tools in each pack: `core`, `crypto-math`, `re-pwn`, `forensics-stego`, `network-web` (`233` CLI, `67` Python libs, `9` GUI, `2` webapp, `2` plugin, `2` format spec). |
| **Mounted CTF MCP Servers** | **5** servers | `strix-knowledge-base`, `strix-tool-intelligence`, `strix-live-intelligence`, `strix-ctf-intelligence-node`, `strix-ctf-top100` (`82` total MCP tools; `46` permitted under the interactive CTF safety allowlist). |
| **AI Provider Adapters** | **14** providers | Multi-provider AI Router (`127.0.0.1:9192`) with automatic failover, cooldowns, token tracking, and offline fallback. |
| **Web Dashboard** | **1** (`127.0.0.1:9195`) | `11` color themes (light & dark), `6` Architecture Explorer modes, `10` report templates, `8` archive/document export formats (+ CSV/MD safe exports). |
| **Visual Brain** | **1** (`127.0.0.1:9196/brain`) | Real-time `60 FPS` interactive graph with `18` visualization layouts. |
| **Automated Regression Suite** | **205 / 205** passing tests | Clean-environment verified functional, isolation, security, and reporting tests. |

---

## 2. How It Works (Architecture & Workflow Diagrams)

### System Architecture

```mermaid
flowchart TB
  USER["Student (Terminal + Browser)"] --> CLI["bin/strix (Native Hybrid Launcher)"]
  USER --> DASH["Dashboard (127.0.0.1:9195)"]
  USER --> BRAIN["Visual Brain (127.0.0.1:9196/brain)"]

  CLI --> ENGINE["Native STRIX Core (bin/strix.real)"]
  CLI --> SKILL["Auto Skill Selector & Scope Guard"]
  ENGINE --> ROUTER["AI Router (127.0.0.1:9192)"]
  ENGINE --> MCP["5 Mounted CTF MCP Servers (46/82 Permitted)"]

  ROUTER --> LLMS["14 Cloud & Local LLM Adapters (Optional)"]
  MCP --> KB["Offline Read-Only FTS5 KB (33,755 Docs)"]
  SKILL --> SPEC["324 Specialists & 1,020 Methodologies"]
  SPEC --> VER["AG-12 Independent Verifier (41 Profiles · 108 Strategies)"]

  VER --> DOCS["~/Desktop/Strix_Hybrid-CTF_V1/<SESSION>/"]
  VER --> DASH
  VER --> BRAIN
```

### Beginner Challenge-Solving Workflow

```mermaid
flowchart LR
  S1["1. Name Session (--session)"] --> S2["2. Add Lab URL or File"]
  S2 --> S3["3. Auto-Pick Skills & Team"]
  S3 --> S4["4. Analyze & Seal Evidence (SHA-256)"]
  S4 --> S5["5. Independent Verification (AG-12)"]
  S5 --> S6["6. Markdown / HTML / PDF Writeup"]
```

**Why this matters:**
- You **do not** have to memorize dozens of tools or prompts on day one.
- Your session folder is named by **you** (for example `College_CTF_2026` or `Sunday_Practice`), never replaced by messy target domains or IP addresses.
- Every finding is sealed with **SHA-256 hashes** and honest status labels so you can trust what is verified vs what still needs manual review.
- **Offline mode works with zero API keys.** Adding optional free-tier API keys unlocks live natural-language reasoning and faster guided explanations.

---

## 3. Requirements

| Requirement | Minimum | Recommended |
|---|---|---|
| **Operating System** | Kali Linux, Ubuntu/Debian 22.04+, or Windows WSL2 | Kali Linux / Ubuntu 24.04 |
| **Python** | Python `3.10+` (`python3-venv`, `python3-pip`) | Python `3.11+` |
| **Core CLI Tools** | `git`, `curl`, `bash`, `tmux` | Same |
| **RAM** | `2 GB` free | `4–8 GB` free (Dashboard uses ~`215–260 MB` PSS) |
| **Disk Space** | `500 MB` free | `1 GB+` free |
| **Optional CTF Helpers** | None (pure-Python analyzers built in) | `file`, `binutils`, `jq`, `sqlite3`, `openssl`, `exiftool`, `binwalk`, `tshark`, `gdb` |

---

## 4. Step-by-Step Installation (Beginner Friendly)

Copy and paste each block one at a time in your terminal.

### Step 1: Install System Prerequisites

On **Kali Linux / Ubuntu / Debian / WSL2**:

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip curl tmux
```

*(Optional — unlocks extra CLI inspection tools for forensics, RE, crypto, and PCAP challenges)*:

```bash
sudo apt install -y file binutils jq sqlite3 openssl exiftool binwalk tshark gdb
```

### Step 2: Clone the Repository

```bash
git clone https://github.com/Aabidak/Strix-CTF-V1.git ~/strix-ctf
cd ~/strix-ctf
```

### Step 3: Create an Isolated Python Virtual Environment & Install Packages

Using a virtual environment (`.venv`) keeps your system Python clean and avoids breaking Kali/Ubuntu packages:

```bash
python3 -m venv --system-site-packages .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -r requirements.txt
```

*(Optional — installs extra analytical packages like `duckdb`, `tree-sitter`, and `z3-solver` if supported on your Python version)*:

```bash
.venv/bin/pip install -r requirements-v82-core.txt
```

### Step 4: Initialize Local Config Files & Runtime Folders

The repository **never** ships real API keys — only clean placeholder templates (`*.example.*`). Copy them to your local gitignored config files and protect permissions (`chmod 600` means only **your** user account can read them):

```bash
cp config/api_keys.env.example config/api_keys.env
chmod 600 config/api_keys.env

cp config/cli-config.example.json config/cli-config.json
chmod 600 config/cli-config.json

cp config/providers.example.json config/providers.json
chmod 600 config/providers.json

mkdir -p run logs strix_runs sessions ctf_projects
chmod +x setup.sh bin/sctf bin/strix bin/strix-ctf scripts/manage_keys.py start_strix_ctf.sh stop_strix_ctf.sh verify_install.sh
```

> **Note about `bin/strix.real` (Handled Automatically by `./setup.sh`):**  
> The compiled native runtime executable `bin/strix.real` (~`111 MB`) exceeds GitHub's `100 MB` Git file limit, so `./setup.sh` automatically downloads it from [GitHub Release `v1.0.0`](https://github.com/Aabidak/Strix-CTF-V1/releases/tag/v1.0.0), verifies its exact SHA-256 (`4d1c8f24e191098c3c575fea34cea663cae3b6c557823927161e89cd0ef483e8`), and installs it at `~/strix-ctf/bin/strix.real`.  
> *(Even without `bin/strix.real`, `./verify_install.sh`, the AI Router `:9192`, Web Dashboard `:9195`, Visual Brain `:9196/brain`, all 5 MCP servers, the 33,755-doc Knowledge Base, and Python CTF tooling work directly.)*

### Step 5 (Optional): Add `strix-ctf` to Your Terminal `PATH`

You can always run `~/strix-ctf/bin/strix`. If you want to type `strix-ctf` from any folder:

```bash
echo 'export PATH="$HOME/strix-ctf/bin:$PATH"' >> ~/.bashrc
source ~/.bashrc
```

---

## 5. Verify Your Installation (16-Check Health Doctor)

Run the built-in health check from any folder (or `./verify_install.sh` inside `~/strix-ctf`):

```bash
sctf doctor
# Equivalent inside the repo:
cd ~/strix-ctf && ./verify_install.sh
```

It checks Python packages, V1 identity & CLI launchers (`sctf` / `bin/strix` / `bin/strix.real` SHA-256), read-only SQLite Knowledge Base (`strix_kb.db`), isolated placeholder secret skipping, all `324` specialists / `13` divisions / `41` verifiers, `2,040` skills, `1,020` methodologies, `60` playbooks, `120` patterns, `315` tools, `14` LLM provider adapters, `108` verification strategies, anti-self-approval, SQLite WAL memory, inline workspace & Desktop docs, `6/6` offline practice pack, Visual Brain graph builder, MCP definitions, live `:9192/:9195/:9196` endpoints (including HTTP `401` fail-closed check), and expanded intelligence records.

---

## 6. Configuring API Keys & LLMs (All 14 Providers)

**Good news for students:** You do **not** need a paid subscription.
- **Zero keys = Offline Mode:** Deterministic inspection, KB search, Dashboard, Visual Brain, and writeup generation all work.
- **Free-tier keys = AI-Assisted Mode:** Providers like **Google Gemini**, **Groq**, and **NVIDIA NIM** offer free-tier developer keys that work great for learning and reasoning.
- **100% Local AI = Ollama:** Run local open-source models on your own GPU/CPU with zero cloud traffic.

### Easiest Way: Interactive Key Manager (`sctf keys`)

Run from any terminal — your pasted API key is **hidden**, saved atomically to `config/api_keys.env` (`chmod 600`), and the AI Router reloads automatically:

```bash
sctf keys                  # Interactive numbered menu (1-14)
sctf keys status           # Check which providers are set (never prints keys)
sctf keys set gemini <KEY> # One-line shortcut (or: sctf keys set ollama on)
sctf keys clear gemini     # Reset a provider back to its placeholder
```

### Manual Way (If You Prefer `nano`)

Open your private, gitignored key file:

```bash
nano ~/strix-ctf/config/api_keys.env
```

Replace **only** the `YOUR_*_HERE` placeholders for providers you have keys for. **Leave every other line untouched** — untouched placeholders are automatically skipped.

Press `Ctrl+O`, `Enter` to save, and `Ctrl+X` to exit `nano`, then keep permissions locked down:

```bash
chmod 600 ~/strix-ctf/config/api_keys.env
```

### All 14 Supported Canonical LLM Providers

| # | Provider | Environment Variable | Typical Student Use |
|---|---|---|---|
| 1 | **NVIDIA NIM** | `NVIDIA_API_KEY` | Strong free-tier reasoning & coding models |
| 2 | **Google Gemini** | `GEMINI_API_KEY` | Fast free-tier multimodal & reasoning (`gemini-2.5-flash`) |
| 3 | **Groq** | `GROQ_API_KEY` | Ultra-fast inference (`openai/gpt-oss-120b`, Llama) |
| 4 | **OpenRouter** | `OPENROUTER_API_KEY` | Unified gateway with optional `:free` models |
| 5 | **OpenAI** | `OPENAI_API_KEY` | Paid GPT models (`gpt-4o-mini`, etc.) |
| 6 | **Anthropic** | `ANTHROPIC_API_KEY` | Paid Claude models |
| 7 | **DeepSeek** | `DEEPSEEK_API_KEY` | Reasoning & coding models |
| 8 | **Mistral** | `MISTRAL_API_KEY` | European open-weight & commercial models |
| 9 | **Cerebras** | `CEREBRAS_API_KEY` | High-speed inference |
| 10 | **Together AI** | `TOGETHER_API_KEY` | Open-weight model hosting |
| 11 | **Fireworks AI** | `FIREWORKS_API_KEY` | Fast open-weight inference |
| 12 | **Hugging Face** | `HF_TOKEN` | HF Inference router models |
| 13 | **Custom OpenAI-Compatible** | `CUSTOM_OPENAI_BASE_URL` / `CUSTOM_OPENAI_API_KEY` / `CUSTOM_OPENAI_MODEL` | University lab server, vLLM, LM Studio, LiteLLM |
| 14 | **Local Ollama** | `OLLAMA_ENABLED=1` (`OLLAMA_BASE_URL=http://127.0.0.1:11434/v1`) | 100% private local AI on your machine |

**Optional Dual-Key Rotation:** Want higher rate limits on free tiers? Add a second key in `config/api_keys.env`, for example `NVIDIA_API_KEY_2=...`, `GEMINI_API_KEY_2=...`, `GROQ_API_KEY_2=...`, or comma-separated `GROQ_API_KEYS=KEY1,KEY2`.

---

## 7. Starting, Opening & Stopping Services

### Check Live URLs (Auto-Starts Router + Dashboard + Visual Brain)

```bash
sctf ui
# Equivalent inside the repo:
cd ~/strix-ctf && bash ./start_strix_ctf.sh
```

You should see HTTP `200` health checks for all three localhost services:
- **Web Dashboard:** `http://127.0.0.1:9195`
- **Visual Brain (60 FPS Graph):** `http://127.0.0.1:9196/brain`
- **AI Router Status:** `http://127.0.0.1:9192/status`
- **Live Token Usage Web UI:** `http://127.0.0.1:9192/tokens/ui`

*(All services bind strictly to `127.0.0.1` localhost — nothing is exposed to the public internet.)*

### Stop Background Services Cleanly

```bash
sctf stop
# Equivalent: bash ~/strix-ctf/stop_strix_ctf.sh
```

### If Ports Are Busy

```bash
STRIX_AUTO_PORT=1 bash ~/strix-ctf/start_strix_ctf.sh
```

*(Note: Ports `9092`, `9095`, and `9096` are reserved and explicitly refused so STRIX Hybrid CTF V1 never interferes with separate Enterprise installations.)*

---

## 8. How to Use It — A-to-Z Beginner Walkthrough

### Scenario A: Start Your First Named CTF Session (Interactive TUI)

```bash
sctf --session College_CTF_2026
# Or simply run `sctf` and type your session name when prompted!
```

- Creates `~/Desktop/Strix_Hybrid-CTF_V1/College_CTF_2026/` automatically.
- Opens the native interactive terminal interface — **no forced 8-question setup wizard**.
- Ask questions in plain English inside the terminal (for example: *"Explain how to check a JWT token for weak algorithms"* or *"Analyze this authorized lab step by step"*).

> **Tip — What to pick when asked `Mount working directory?`:**  
> - If you ran `sctf` from your home folder (`~` / `/home/youruser`), select **`Skip`** so your entire home directory is **not** mounted writable inside the sandbox.  
> - If you want the agent to edit challenge files directly, `cd` into a small dedicated folder (like `~/ctf_work/day1/`) first, then choose **`Mount`**.

### Scenario B: Authorized Web CTF Lab Challenge

```bash
sctf --session Web_Practice_01 \
  -t http://127.0.0.1:8080/labs/LAB-001 \
  --ctf-category web \
  --auth-mode lab
```

### Scenario C: Offline File Challenge (Crypto / Forensics / Stego / RE / Pwn / PCAP)

```bash
sctf --session Crypto_Practice \
  --ctf-category crypto \
  --workspace-file ./cipher.txt \
  --instruction "Inspect this ciphertext, explain every decoding step for a beginner, and verify any candidate flag"
```

### Scenario D: Passive Study & Knowledge-Base Mode (Zero Active Probing)

```bash
sctf --session Study_Notes \
  --passive-only \
  --instruction "Explain SQL injection prevention and blind detection patterns using the offline KB"
```

### Scenario E: Built-In 6-Challenge Offline Practice Pack (Zero API Keys)

```bash
sctf practice
```

Runs 6 self-contained beginner challenges (layered crypto, repeating XOR, weak RSA, zero-width stego, PCAP HTTP, obfuscated JS RE) through `CTFWorkspaceEngine` and checks blind SHA-256 verification.

### Scenario F: Keyboard Shortcuts & Session Controls

| Shortcut / Command | What It Does |
|---|---|
| `F2` *(inside TUI)* | Open live floating **Settings** panel |
| `F9` *(inside TUI)* | **Pause / Resume** active run in-place (`0` tokens used while paused!) |
| `Ctrl+C` *(inside TUI)* | Cleanly quit the terminal UI |
| `sctf pause` | Pause an active session from a second terminal |
| `sctf resume [run]` | Resume a paused session or pick a previous run |
| `sctf settings` | Open interactive Settings & Control Center |
| `sctf tokens` | View live token usage & speeds (`--once`, `--json`, `--reset`) |
| `sctf --live-tokens ...` | Launch a companion live token monitor alongside your run |
| `sctf --report` | Rebuild session Markdown, HTML, PDF & Evidence Manifests |

---

## 9. Complete CLI Commands & Flags Reference

All flags below work with `sctf` (or `~/strix-ctf/bin/strix`):

| Flag / Subcommand | Purpose |
|---|---|
| `--session <NAME>` | Name your CTF session independently of any target; saves writeups to `~/Desktop/Strix_Hybrid-CTF_V1/<NAME>/`. |
| `-t, --target <TARGET>` | Authorized URL, localhost lab, repo, directory, domain, or IP (repeatable). |
| `--target-list <PATH>` | Text file with one authorized target per line. |
| `--ctf-category <cat>` | Hint category: `web`, `crypto`, `forensics`, `rev`, `pwn`, `misc`, `network`, `osint`. |
| `--workspace-file <PATH[:DEST]>` | Copy a local artifact safely into `/workspace` (your original file stays unchanged). |
| `--instruction "<text>"` | Inline plain-English instructions or learning goal. |
| `--instruction-file <PATH>` | Load detailed instructions from a text/Markdown file. |
| `--skills <names>` | Override auto-skill selection with comma-separated skill IDs. |
| `--skills-dir <PATH>` | Add extra custom skills directories. |
| `--desktop-dir <DIR>` | Override the default OS Desktop folder for session writeups. |
| `--auth-mode {operator,strict,lab}` | Authorization boundary (`lab` restricts to loopback/RFC1918 only; `--strict-auth` / `--lab-mode` shorthands). |
| `--passive-only` | Read-only analysis, offline KB lookup & reporting only. |
| `--fresh` | Start a clean run ID without reusing prior phase state. |
| `--rerun <ids>` | Rerun specific comma-separated methodology IDs. |
| `-n, --non-interactive` | Run headless without TUI and exit on completion. |
| `--max-budget <USD>` / `--max-turns <N>` | Hard spending or turn caps. |
| `-r [RUN_NAME]` | Resume a named prior run. |
| `--ctf, --ctf-mode` | Ensure isolated CTF Intelligence MCP servers stay mounted. |
| `sctf tokens [--once\|--json\|--reset]` | Check live AI token counters and speed. |
| `sctf settings` | Configure preferred model, theme, and profiles. |
| `sctf view [RUN]` | Inspect a completed or running session. |
| `sctf completions <bash\|zsh\|fish>` | Generate shell tab completion. |
| `sctf --help` / `sctf --full-help` | Print beginner cheat sheet or full native CLI help menu. |

---

## 10. Dashboard, Visual Brain & Report Designer Tour

Open these URLs after running `sctf ui` (or `bash ~/strix-ctf/start_strix_ctf.sh`):

### Dashboard (`http://127.0.0.1:9195`)
- **System Overview:** Live service health (`36/38` components), router status, curated KB count (`33,755` docs + any learned lessons in your local `_shared_ctf_knowledge.db`), RAM/CPU/disk headroom.
- **CTF Operations & Findings:** Separates unverified proposals from **AG-12 Independently Verified** findings.
- **Architecture Explorer (`/#architecture-graph`):** `6` interactive views showing how modules, MCP servers, tools, and evidence connect.
- **Documentation Studio & Report Designer:** `10` report templates, `8` export formats (`pdf`, `docx`, `html`, `json`, `sarif`, `evidence_zip`, `manifest`, `bundle_zip`) + safe `csv`/`md` exports.
- **11 Themes:** Switch between dark themes (e.g., *Imperial Burgundy*, *Royal Sapphire*, *Emerald Titanium*, *Obsidian Gold*) and light themes (e.g., *Daylight Clarity*) with zero layout overflow.
- **Standby Behavior:** When no session is active, screens cleanly show `Standby` instead of confusing `UNKNOWN` errors.

### Visual Brain (`http://127.0.0.1:9196/brain`)
- Live `60 FPS` interactive graph of specialists, MCP tools (`46/82 Permitted`), methodologies, decisions, and evidence lineage.
- **`18` built-in layouts**, including *Brain Cortex*, *Human Brain*, *Sunburst Chord*, *Hex Honeycomb*, *3D Isometric*, *Silk Fan*, *Neuron Tree*, and *AI Hologram*.
- Live timeline stream showing real-time reasoning events as you work.

---

## 11. Where Your Session Writeups & Evidence Are Saved

Every time you run `sctf --session <SESSION_NAME>`, STRIX automatically creates a private (`0700` folder, `0600` files) study folder on your Desktop:

```text
~/Desktop/Strix_Hybrid-CTF_V1/
└── College_CTF_2026/
    ├── Challenge1_CryptoAgent.md       # Step-by-step writeup for Challenge 1
    ├── Challenge2_WebAgent.md          # Step-by-step writeup for Challenge 2
    ├── Session_Summary.md              # Overview of all challenges & statuses
    ├── Session_Report.html             # Printable styled HTML report
    ├── Session_Report.pdf              # WeasyPrint PDF report (%PDF-1.7)
    ├── Evidence_Manifest.json          # SHA-256 hashes of every artifact & output
    └── evidence/
        ├── verification_ledger.jsonl   # Append-only verification audit trail
        └── ...                         # Saved sealed evidence files
```

- **Masked disclosure by default** so sharing study notes does not accidentally leak sensitive tokens or full flags.
- **Collision safe:** Starting a second unrelated session with the same name never silently overwrites old evidence.

---

## 12. Understanding the 7 Verification States (Anti-Hallucination)

AI models sometimes guess plausible-looking flags. STRIX prevents false confidence by separating proposals from independent proof (`proposer != verifier`):

| State | Meaning |
|---|---|
| `SOLVED_VERIFIED` | Independently verified via matching hash, proof artifact, or accepted platform receipt. |
| `CANDIDATE` | Looks like a possible flag format, **not** yet independently proven — keep checking! |
| `INCONCLUSIVE` | Insufficient evidence or missing validator/receipt; honest pause instead of guessing. |
| `PARTIAL` | Useful intermediate progress made (decoded layer, mapped endpoint, hint found), flag not recovered yet. |
| `INVALID` | Rejected by format, decoy check, expected hash mismatch, or **anti-self-approval** rule. |
| `BLOCKED` | Stopped by scope boundary, missing tool/key, or rate limit. |
| `INTERRUPTED` | Run paused or exited before finishing; safe to resume later. |

---

## 13. Repository Structure Map

```text
Strix-CTF-V1/
├── bin/
│   ├── sctf                       # Simple global CLI launcher (linked to ~/.local/bin/sctf)
│   ├── strix                      # Main native hybrid launcher (bin/strix.real downloaded by ./setup.sh)
│   └── strix-ctf                  # Companion CTF helper launcher
├── scripts/
│   └── manage_keys.py             # Interactive 14-provider API key manager (chmod 600, atomic write)
├── config/
│   ├── api_keys.env.example       # 14-provider placeholder template (copy -> api_keys.env)
│   ├── cli-config.example.json    # CLI router config template (copy -> cli-config.json)
│   ├── providers.example.json     # Provider registry template (copy -> providers.json)
│   └── mcp-config.example.json    # MCP server template
├── ctf/                           # Session documentation, 7-state verification, memory store
├── intelligence/                  # 324 specialists, 2,040 skills, 1,020 methods, 14 providers, KB retriever
├── nexus/                         # Canonical counts, call graph, observability, docs studio APIs
├── enterprise_ui/                 # Dashboard frontend (11 themes, Architecture Explorer, Report Designer)
├── visual_brain/                  # 60 FPS Visual Brain frontend (18 layouts)
├── knowledge-base/
│   ├── strix_kb.db                # 9,425 core security documents (SQLite FTS5, read-only)
│   └── strix_ctf_expanded_kb.db   # 24,330 CTF documents (SQLite FTS5, read-only)
├── skills/                        # Domain & CTF SKILL.md definitions
├── mcp_ctf_server.py              # CTF Intelligence Node MCP server (56 tools)
├── mcp_kb_server.py               # Knowledge Base MCP server
├── mcp_tool_intel_server.py       # Tool Intelligence MCP server
├── mcp_live_intel_server.py       # Live Intelligence MCP server
├── mcp_ctf_top100/                # Top-100 CTF MCP server
├── strix_router.py                # 14-provider AI Router (127.0.0.1:9192)
├── skill_dashboard.py             # Unified Dashboard & Visual Brain backend (:9195 / :9196)
├── skill_selector.py              # Automatic skill & specialist selection engine
├── desktop_sync.py                # Desktop session documentation sync watcher
├── setup.sh                       # One-time permanent setup (.venv, strix.real SHA-256, 0600 configs, sctf link)
├── start_strix_ctf.sh             # Start :9192 / :9195 / :9196 safely
├── stop_strix_ctf.sh              # PID-scoped safe service stopper
├── verify_install.sh              # 16-check installation health doctor (sctf doctor)
├── tests/                         # 205 automated regression tests
├── AUTHORIZED_USE.md              # Rules of engagement & educational use policy
├── BEGINNER_SETUP_GUIDE.md        # Quick-start reference
└── CTF_COMMANDS_A_TO_Z.md         # Command cheat sheet
```

---

## 14. Troubleshooting FAQ (Common Beginner Issues)

<details>
<summary><b>1. <code>Model connection failed</code> when I launch <code>sctf</code></b></summary>

1. Make sure background services are running: `sctf ui` (or `bash ~/strix-ctf/start_strix_ctf.sh`).
2. Check router health: `curl http://127.0.0.1:9192/health` (should return HTTP `200`).
3. Verify at least one key is configured with `sctf keys status` (or run `sctf keys` to add Gemini, Groq, NVIDIA NIM, or enable local Ollama).
4. If a provider returns HTTP `402` (quota exhausted) or `429` (rate limited) or `503` (temporary outage), switch to another free-tier provider such as Gemini, Groq, or NVIDIA NIM.
</details>

<details>
<summary><b>2. <code>bin/strix.real: No such file or directory</code></b></summary>

Simply re-run `./setup.sh` with internet access — it automatically downloads the verified native runtime binary (`bin/strix.real`) from [GitHub Release `v1.0.0`](https://github.com/Aabidak/Strix-CTF-V1/releases/tag/v1.0.0) and validates its SHA-256 checksum.
</details>

<details>
<summary><b>3. Port <code>9192</code>, <code>9195</code>, or <code>9196</code> is already in use</b></summary>

Run `sctf stop` first, or start automatically on free ports with:
```bash
STRIX_AUTO_PORT=1 bash ~/strix-ctf/start_strix_ctf.sh
```
</details>

<details>
<summary><b>4. Dashboard shows <code>Standby</code> and <code>0</code> findings</b></summary>

That is normal before you start a challenge! Launch `sctf --session My_First_CTF` to begin tracking a live session.
</details>

<details>
<summary><b>5. How do I run the 205-test verification suite?</b></summary>

```bash
cd ~/strix-ctf
.venv/bin/python -m pytest -q
```
</details>

<details>
<summary><b>6. How do I keep my API keys safe from accidental Git commits?</b></summary>

Only ever put real keys inside **`config/api_keys.env`** or **`config/cli-config.private.json`** (both are in `.gitignore` and should be `chmod 600`). Never paste real keys into `*.example.*` files, README notes, or chat logs.
</details>

---

## 15. Security, Privacy & Authorized Use Rules

Read [AUTHORIZED_USE.md](AUTHORIZED_USE.md) before running any challenge.

- **Authorized targets only:** Use STRIX Hybrid CTF V1 strictly on CTF competitions, university labs, your own local containers, or platforms where you have explicit permission.
- **Localhost binding:** Router (`:9192`), Dashboard (`:9195`), and Visual Brain (`:9196`) bind exclusively to `127.0.0.1`.
- **Fail-closed private evidence:** `/api/admin/ctf/private-evidence?reveal=1` returns **HTTP `401`** by default unless an explicit operator token is configured.
- **Safe static RE:** Binary analysis inspects ELF/PE/script artifacts statically without executing untrusted challenge binaries on your host.
- **Zero shipped secrets:** Every distributed config file contains placeholders only.

---

**Happy Learning & Happy Flag Hunting!** If you run into a setup issue, check `sctf doctor` and `http://127.0.0.1:9192/status` first.
