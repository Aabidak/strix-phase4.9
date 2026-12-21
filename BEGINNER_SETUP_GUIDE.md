# Beginner Setup Guide — STRIX Phase 4.9 (CTF Student Edition)

Welcome! This step-by-step guide walks you through installing **STRIX Phase 4.9** on **Kali Linux**, **Ubuntu / Debian**, or **Windows WSL2 (Ubuntu/Kali)** in under 3 minutes — even if this is your very first CTF tool.

---

## Step 1: Check Prerequisites

You only need:
- **Linux / Kali / Ubuntu / Debian / WSL2**
- **Python 3.10+** and `git`
- **~250 MB** of free disk space

On a fresh Ubuntu/Debian/WSL2 system, install the basic prerequisites first:

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip curl
```

*(Optional but helpful for advanced CTF challenges)* Install standard Linux/Kali forensic & binary utilities:

```bash
sudo apt install -y file binutils exiftool binwalk tshark gdb
```

> **Don't worry if you skip the optional tools!** STRIX Phase 4.9 includes pure-Python built-in engines for Crypto, RSA, Steganography, PNG/ZIP/PDF/SQLite Forensics, ELF Mitigation Profiling, and PCAP Parsing.

---

## Step 2: Clone & Run the Installer

```bash
git clone https://github.com/Aabidak/strix-phase4.9.git
cd strix-phase4.9
./install.sh
```

What `./install.sh` does safely inside the folder:
1. Creates an isolated Python virtual environment (`.venv`) so your system Python is untouched.
2. Installs the lightweight dependencies in `requirements.txt`.
3. Copies placeholder-only templates into `config/api_keys.env` and `config/cli-config.json`.
4. Installs the `strix-ctf` command into `~/.local/bin/strix-ctf`.

If `~/.local/bin` is not in your `PATH` yet, add it once:

```bash
echo 'export PATH="$HOME/.local/bin:$PATH"' >> ~/.bashrc
source ~/.bashrc
```

*(If you use Zsh on Kali Linux, replace `~/.bashrc` with `~/.zshrc`.)*

---

## Step 3: Verify Everything Works (Offline!)

Run the automated health doctor:

```bash
./verify_install.sh
```

You should see **`8 passed, 0 failed`** immediately — without needing any API key!

Now run the built-in **6-Challenge Offline CTF Practice Pack** and generate aligned Markdown + HTML writeups:

```bash
strix-ctf practice --dir ./my_practice --verify --report ./my_practice/writeups
```

Open any generated writeup to see how STRIX documents the exact working method and flag proof:

```bash
cat ./my_practice/writeups/PRAC-02_writeup.md
```

---

## Step 4 (Optional): Add Free API Keys for the AI Router

All core `strix-ctf` tools work 100% offline. If you also want to use the **Multi-Provider AI Router (`:9092`)**, add **any one or more** free-tier API keys to `config/api_keys.env`:

```bash
nano config/api_keys.env
```

Replace only the provider(s) you sign up for — leave the rest untouched (`YOUR_*_API_KEY_HERE` placeholders are automatically skipped):

| Provider | Free Tier Link | Env Variable |
|---|---|---|
| **Groq** *(fastest free tier)* | https://console.groq.com/keys | `GROQ_API_KEY` |
| **Google Gemini** | https://aistudio.google.com/apikey | `GEMINI_API_KEY` |
| **OpenRouter** | https://openrouter.ai/keys | `OPENROUTER_API_KEY` |
| **NVIDIA NIM** | https://build.nvidia.com/ | `NVIDIA_API_KEY` |

> **Security Rule:** Never push or share your `config/api_keys.env` file. It is already listed in `.gitignore`.

---

## Step 5 (Optional): Launch the Local Web Dashboard & Visual Brain

```bash
./start_strix.sh
```

Open in your browser (localhost-only):
- **Skill, CTF & Knowledge Base Dashboard:** http://127.0.0.1:9095
- **Visual Brain Telemetry UI:** http://127.0.0.1:9096/brain
- **AI Router Status:** http://127.0.0.1:9092/status

Stop all local STRIX Phase 4.9 background services anytime:

```bash
./stop_strix.sh
```

### Using Custom Ports (if 9092/9095/9096 are busy)

```bash
STRIX_ROUTER_PORT=19092 STRIX_DASHBOARD_PORT=19095 STRIX_BRAIN_PORT=19096 ./start_strix.sh
```

---

## Troubleshooting

| Symptom | Fix |
|---|---|
| `strix-ctf: command not found` | Add `~/.local/bin` to your `PATH` (see Step 2) or run `./.venv/bin/python ./bin/strix-ctf ...`. |
| `python3 -m venv` fails on Ubuntu/WSL | Install `sudo apt install -y python3-venv`. |
| Port already in use on `./start_strix.sh` | Run `./stop_strix.sh` or set custom ports (`STRIX_ROUTER_PORT`, `STRIX_DASHBOARD_PORT`, `STRIX_BRAIN_PORT`). |
| Want to run full unit tests | Run `./.venv/bin/pytest -v tests/test_phase49_ctf_suite.py` (14/14 tests should pass). |
