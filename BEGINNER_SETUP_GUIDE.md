# Beginner Setup Guide — STRIX Phase 4.9.2 (Complete Portable CTF Edition)

This guide gets you running **STRIX Phase 4.9.2** on **Kali Linux**, **Ubuntu / Debian**, or **Windows WSL2** in under 3 minutes — with zero prior experience required.

---

## Step 1: Prerequisites

- **Linux / Kali / Ubuntu / Debian / WSL2**
- **Python 3.10+** and `git`
- **~250 MB** free disk space

On Ubuntu/Debian/WSL2:

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip curl
```

*(Optional — not required because pure-Python analyzers are built in)*:

```bash
sudo apt install -y file binutils exiftool binwalk tshark gdb
```

---

## Step 2: Clone & Install

```bash
git clone https://github.com/Aabidak/strix-phase4.9.git
cd strix-phase4.9
./install.sh
```

If `~/.local/bin` is not yet in your `PATH`, add it once:

```bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc
source ~/.bashrc
```

*(On Kali Zsh, use `~/.zshrc` instead of `~/.bashrc`.)*

---

## Step 3: Launch STRIX & Run `"Start CTF challenge"`

```bash
strix
```

Inside the interactive STRIX prompt (`strix> `), type:

```text
Start CTF challenge
```

STRIX guides you step by step:
1. Challenge title & description
2. Category (`auto` automatically detects it from your files/input)
3. Challenge files (one or multiple paths), pasted encoded data/source code, and/or an authorized isolated CTF lab URL *(press Enter to skip URL for offline challenges!)*
4. Expected flag prefix (default auto-matches `CTF{}`, `flag{}`, `picoCTF{}`, `HTB{}`, `THM{}`)

STRIX automatically builds a **10-step investigation TODO plan** (`PENDING` → `RUNNING` → `COMPLETED`/`BLOCKED`/`FAILED`/`VERIFIED`), queries the **9,425-doc Knowledge Base**, coordinates specialists (`CTF-00`–`CTF-11`), collects evidence, distinguishes **Confirmed** vs **Unverified Candidate** flags, gives progressive hints, and saves a reproducible Markdown + HTML + JSON writeup!

---

## Step 4: Start the Dashboard & Functional Visual Brain

```bash
./start_strix.sh
./verify_install.sh
```

Open in your browser (`127.0.0.1` localhost-only):
- **Web Dashboard & Interactive CTF Workspace:** http://127.0.0.1:9095/
- **Functional Visual Brain (Live CTF Graph):** http://127.0.0.1:9096/brain
- **AI Router Status (Optional):** http://127.0.0.1:9092/status

To use custom ports if `9092/9095/9096` are already busy:

```bash
STRIX_ROUTER_PORT=19092 STRIX_DASHBOARD_PORT=19095 STRIX_BRAIN_PORT=19096 ./start_strix.sh
```

Stop services cleanly anytime:

```bash
./stop_strix.sh
```

---

## Step 5 (Optional): Enable AI-ASSISTED MODE

Everything above works **100% in OFFLINE MODE** with zero API keys. To add optional LLM challenge explanation and interactive `ask` Q&A:

```bash
nano config/api_keys.env
```

Replace **any one or more** `YOUR_*_HERE` placeholder with a free-tier key (leave the rest untouched — placeholders are skipped automatically):
- **NVIDIA NIM:** `NVIDIA_API_KEY` (https://build.nvidia.com/)
- **Google Gemini:** `GEMINI_API_KEY` (https://aistudio.google.com/apikey)
- **Groq** *(fast free tier)*: `GROQ_API_KEY` (https://console.groq.com/keys)
- **OpenRouter:** `OPENROUTER_API_KEY` (https://openrouter.ai/keys)
- **Also supported:** `OPENCODE_API_KEY`, `ORCAROUTER_API_KEY`, `CEREBRAS_API_KEY`, `MISTRAL_API_KEY`, `SAMBANOVA_API_KEY`, `GITHUB_TOKEN`, `HF_TOKEN`, `COHERE_API_KEY`, plus optional keyless `POLLINATIONS_ENABLED=1` / local `G4F_ENABLED=0`.

Then restart services (`./stop_strix.sh && ./start_strix.sh`) and run `mode` inside `strix` to confirm `AI-ASSISTED MODE`. If an upstream API fails, STRIX automatically recovers back to Offline guidance.
