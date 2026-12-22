# Beginner Setup Guide — STRIX CTF v1.0.0

This guide gets you running **STRIX CTF v1.0.0** on **Kali Linux**, **Ubuntu / Debian**, or **Windows WSL2** in under 3 minutes — no API keys or prior setup required.

---

## Step 1: Check Prerequisites

You need:
- **Linux / Kali / Ubuntu / Debian / WSL2**
- **Python 3.10+** (`python3-venv` and `python3-pip`)
- `git` and `curl`

On Ubuntu/Debian/WSL2:
```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip curl
```

*(Optional CLI helpers — pure-Python solvers still work without them)*:
```bash
sudo apt install -y file binutils jq sqlite3 openssl exiftool binwalk tshark gdb
```

---

## Step 2: Install STRIX CTF

Inside your cloned `strix-ctf` folder:
```bash
chmod +x install.sh start_strix_ctf.sh stop_strix_ctf.sh verify_install.sh
./install.sh
```

What `./install.sh` creates:
- `.venv/` using `--system-site-packages` (keeps system Python clean)
- Placeholder-only local config files: `.env`, `config/api_keys.env`, `config/providers.json`, `config/settings.json`, `config/mcp-config.json`
- Isolated workspace directories: `ctf_projects/`, `logs/`, `data/`

By default, `./install.sh` **does not** modify `~/.local/bin`. Run `./bin/strix` directly — or opt in with `./install.sh --install-user-bin` if you want `strix-ctf` on your user `PATH`.

To inspect optional tool packs (read-only — never changes system packages):
```bash
./install.sh --tool-pack core
./install.sh --tool-pack crypto-math
./install.sh --tool-pack re-pwn
./install.sh --tool-pack forensics-stego
./install.sh --tool-pack network-web
```

---

## Step 3: Verify Everything Works

```bash
./verify_install.sh
```
You should see all 14 offline checks pass (`0 failed`), covering Python packages, CLI status, read-only KB (`9,425` docs), placeholder skipping, `240` specialists, `630` skills, `225` methodologies, `30` playbooks, `120` patterns, `168` tools, `14` providers, `60` verification strategies, `11`-table SQLite WAL memory, inline workspace solving, `6/6` practice pack, Visual Brain graph builder, and `15` MCP tool definitions.

---

## Step 4: Try Your First Guided CTF Challenge

```bash
./bin/strix
```
At the `strix-ctf> ` prompt, type:
```text
Start CTF challenge
```
Follow the prompts to provide:
1. A challenge title & optional description
2. Category (`auto` detects it automatically using `120` patterns)
3. Artifact file paths (single or multiple) and/or pasted encoded text/code
4. Optional authorized CTF lab URL *(press Enter to skip for offline challenges!)*
5. Flag prefix (`CTF`, `picoCTF`, `HTB`, `flag`, etc.)
6. Optional blind SHA-256 hash to independently confirm the flag

STRIX CTF will:
- Build a dynamic **5–9 specialist team** from the **240-specialist registry**
- Execute the **10-step investigation workflow** & **6-state TODO DAG** (`PENDING`, `RUNNING`, `COMPLETED`, `BLOCKED`, `FAILED`, `VERIFIED`)
- Recommend relevant **skills**, **methodologies**, **playbooks**, and **read-only KB references**
- Run **Independent Verification Authority** checks (strictly separating `VERIFIED` vs `CANDIDATE` vs `INVALID`)
- Save reproducible Markdown, HTML, and JSON writeups inside `ctf_projects/<workspace_id>/reports/`

---

## Step 5: Run the Built-In 6-Challenge Offline Practice Pack

```bash
./bin/strix practice
```
All 6 beginner-friendly offline challenges run through full STRIX CTF Workspaces and finish **`VERIFIED` (`6/6`)**.

---

## Step 6: Start the Dashboard & Visual Brain UI

```bash
./start_strix_ctf.sh
```
Open in your browser (`127.0.0.1` localhost only):
- **Web Dashboard:** http://127.0.0.1:9195/
- **Visual Brain (Live CTF Graph):** http://127.0.0.1:9196/brain
- **AI Router Status (Optional):** http://127.0.0.1:9192/status

*(These ports are completely isolated from Enterprise ports `9092/9095/9096`.)*

Stop services cleanly anytime:
```bash
./stop_strix_ctf.sh
```

---

## Step 7 (Optional): Enable AI-Assisted Mode

STRIX CTF works **100% offline** with zero API keys. To add optional natural-language explanations and `ask` Q&A:

```bash
nano config/api_keys.env
```
Replace **only** the `YOUR_*_HERE` placeholder(s) for providers you have keys for (leave unused entries untouched — placeholders are skipped automatically). You can also enable local Ollama (`OLLAMA_ENABLED=1`) or a custom OpenAI-compatible endpoint (`CUSTOM_OPENAI_*`).

Then restart services and verify:
```bash
./stop_strix_ctf.sh && ./start_strix_ctf.sh
./bin/strix providers --profile BALANCED
```
If an external API fails or is unreachable, STRIX CTF automatically falls back to deterministic Offline guidance.
