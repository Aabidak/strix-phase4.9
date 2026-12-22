# Beginner Setup Guide — STRIX Hybrid CTF V1 (`V1.0.0`)

**Technical ID:** `Strix_Hybrid-CTF_V1` · **Release:** `V1.0.0` · **Authorized Use:** [AUTHORIZED_USE.md](AUTHORIZED_USE.md)

Get **STRIX Hybrid CTF V1** permanently installed on **Kali Linux**, **Ubuntu / Debian**, or **Windows WSL2** with **3 simple commands** — works **100% offline** with zero paid API keys, or with optional free-tier LLMs.

---

## Step 1: One-Time Permanent Setup (`./setup.sh`)

Run this once in your terminal:

```bash
git clone https://github.com/Aabidak/Strix-CTF-V1.git ~/strix-ctf
cd ~/strix-ctf
./setup.sh
```

What `./setup.sh` sets up automatically (safe and idempotent — re-running never deletes your keys):
1. Checks and installs missing base OS tools (`git`, `python3`, `python3-venv`, `python3-pip`, `curl`, `tmux`).
2. Creates an isolated `.venv/` (`--system-site-packages`) and installs `requirements.txt`.
3. Downloads the native runtime binary **`bin/strix.real`** from [GitHub Release `v1.0.0`](https://github.com/Aabidak/Strix-CTF-V1/releases/tag/v1.0.0) and verifies its exact SHA-256 (`4d1c8f24e191098c3c575fea34cea663cae3b6c557823927161e89cd0ef483e8`).
4. Creates runtime directories (`run/`, `logs/`, `strix_runs/`, `sessions/`, `ctf_projects/`) and `chmod 600` private config files from placeholder templates (never overwrites existing keys).
5. Installs the permanent global command **`sctf`** into `~/.local/bin/sctf` (and adds `~/.local/bin` to `~/.bashrc` / `~/.zshrc` without touching any separate `~/.strix` Enterprise installation).
6. Starts local background services on `127.0.0.1` (`:9192` Router, `:9195` Dashboard, `:9196` Visual Brain).

*(If `sctf` says "command not found" in your current terminal tab, run `source ~/.bashrc` once or open a new tab.)*

*(Optional CLI helpers — pure-Python solvers still work without them)*:
```bash
sudo apt install -y file binutils jq sqlite3 openssl exiftool binwalk tshark gdb
```

---

## Step 2 (Optional): Configure API Keys (`sctf keys`)

STRIX Hybrid CTF V1 works **offline** for deterministic solving, Knowledge Base search, Dashboard, Visual Brain, and writeups. To unlock AI-assisted explanations and reasoning with free-tier keys (**Google Gemini**, **Groq**, **NVIDIA NIM**) or local **Ollama**:

```bash
sctf keys                  # Interactive numbered menu (1-14); pasted keys are hidden
sctf keys status           # Check configured vs unset providers (never prints raw keys)
sctf keys set gemini <KEY> # One-line shortcut (or: sctf keys set ollama on)
sctf keys clear gemini     # Reset a provider back to its placeholder
```

Keys are saved atomically to gitignored `config/api_keys.env` (`chmod 600`), and the AI Router (`:9192`) reloads automatically.

---

## Step 3: Run STRIX Hybrid CTF V1 From Any Folder

```bash
# Launch interactively (auto-starts services & asks for your session name)
sctf

# Or jump directly into a named session
sctf --session College_CTF_2026

# Run the built-in 6-challenge offline practice pack (zero API keys required!)
sctf practice

# Check live Dashboard, Visual Brain & AI Router URLs
sctf ui

# Run the 16-check health doctor
sctf doctor
```

> **Tip — `Mount working directory?` prompt:**  
> If you launched `sctf` from your home directory (`~`), choose **`Skip`** so your full home folder is not mounted writable in the sandbox. If working with local challenge files, `cd` into a small dedicated folder first (or pass `--workspace-file ./artifact`).

---

## What You Get Out of the Box (Verified V1.0.0 Inventory)

- **324 specialist agent profiles** across **13 divisions** (`41` independent verifiers, `32` dedicated verification division)
- **108 verification strategies** enforcing anti-self-approval (`proposer != verifier`)
- **33,755 offline curated knowledge documents** (`9,425` core + `24,330` CTF docs, read-only SQLite FTS5)
- **2,040 CTF agentic skills** · **1,020 analysis methodologies** · **60 educational playbooks** · **120 classification patterns**
- **315 tool intelligence records** across `5` packs (`core`, `crypto-math`, `re-pwn`, `forensics-stego`, `network-web`)
- **5 mounted CTF MCP servers** (`82` total MCP tools; `46` permitted under the interactive safety allowlist)
- **14 LLM provider adapters** with automatic failover, cooldowns, token accounting, and offline fallback
- **Web Dashboard** (`127.0.0.1:9195`, `11` themes, `6` Architecture Explorer modes, `10` report templates)
- **60 FPS Visual Brain** (`127.0.0.1:9196/brain`, `18` visualization layouts)
- **205 / 205 passing automated regression tests**

---

## Live Browser URLs & Session Writeups

Run `sctf ui` anytime to verify HTTP `200` and display URLs (localhost `127.0.0.1` only):
- **Web Dashboard:** `http://127.0.0.1:9195`
- **Visual Brain:** `http://127.0.0.1:9196/brain`
- **AI Router Status:** `http://127.0.0.1:9192/status`
- **Live Token Monitor:** `http://127.0.0.1:9192/tokens/ui`

Every session automatically writes clean, masked, reproducible study notes to your Desktop:

```text
~/Desktop/Strix_Hybrid-CTF_V1/<SESSION_NAME>/
├── Challenge1_<ActualAgentName>.md
├── Session_Summary.md
├── Session_Report.html
├── Session_Report.pdf
├── Evidence_Manifest.json
└── evidence/
```

Stop background services cleanly anytime:
```bash
sctf stop
```

For the full flag, CLI, and HTTP API reference, see [CTF_COMMANDS_A_TO_Z.md](CTF_COMMANDS_A_TO_Z.md) and [README.md](README.md).
