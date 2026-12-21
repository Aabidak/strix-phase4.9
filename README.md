# STRIX Phase 4.9.2 — Portable Authorized CTF Investigation Workstation

**STRIX Phase 4.9.2** is a self-contained, portable, unified **STRIX** workstation tailored for students participating in **authorized cybersecurity training labs and legitimate CTF competitions**.

It integrates the complete STRIX workflow into one application:
- **Interactive STRIX Terminal (`strix`)** with natural `"Start CTF challenge"` guided onboarding
- **Evidence-Driven Multi-Stage Reasoning** supporting `Beginner`, `Intermediate`, `Advanced`, `Expert`, `Insane`, and `Titan` difficulties
- **Dynamic Challenge-Specific TODO DAG** (`PENDING` · `RUNNING` · `COMPLETED` · `BLOCKED` · `FAILED` · `VERIFIED`)
- **12 Dedicated CTF Specialists** (`CTF-00` Coordinator through `CTF-11` Independent Flag Verifier)
- **Three Learning Modes** (`guided`, `practice`, `analysis`) & **Three Investigation Profiles** (`quick`, `standard`, `deep`)
- **Web Dashboard (`:9095`)** & **Live Visual Brain (`:9096/brain`)** showing real workspaces, categories, specialists, TODO dependencies, consulted KB documents, evidence, candidate/verified flags, and unresolved objectives (zero fake activity)
- **Dual Operating Modes:** **OFFLINE MODE** (100% deterministic local CTF analysis, zero API keys required) and **AI-ASSISTED MODE** (optional local AI Router `:9092` supporting 14 provider slots with automatic Offline fallback)
- **9,425-Document Offline Security Knowledge Base** (`knowledge-base/strix_kb.db`), 4 MCP interfaces, and aligned `.md` / `.html` / `.json` writeups

---

## Step-by-Step Installation & Setup

### Step 1: Prerequisites
Ensure you have:
- **Linux / Kali / Ubuntu / macOS / WSL2** with `git`, `bash`, and **Python 3.10+** (`python3-venv` & `pip`)
- Optional helpful CTF CLI tools (used automatically when installed; pure-Python solvers still work without them):
  - `file`, `strings` (`binutils`), `xxd`, `exiftool`, `binwalk`, `tshark`, `readelf`, `objdump`, `nm`, `curl`

### Step 2: Clone & Install (Independent Virtual Environment)
```bash
git clone https://github.com/Aabidak/strix-phase4.9.git
cd strix-phase4.9
chmod +x install.sh start_strix.sh stop_strix.sh verify_install.sh
./install.sh
```
What `./install.sh` does safely:
1. Creates an isolated Python `.venv/` inside this repository (does not pollute system Python or any other STRIX installation).
2. Installs required Python packages from `requirements.txt` (`fastapi`, `uvicorn`, `pydantic`, `pillow`, `pyyaml`, `markdown`, `openpyxl`, etc.).
3. Makes `bin/strix` and `bin/strix-ctf` executable and checks optional host tools.
4. Copies starter config templates without overwriting any existing personal configuration.

> **Tip:** Add `bin/` to your shell `PATH` (optional) so you can run `strix` from anywhere:
> ```bash
> export PATH="$(pwd)/bin:$PATH"
> ```
> Or run `./bin/strix` directly from the project directory.

---

## Step 3: API Key Configuration Setup (Optional — Offline Works Without Keys!)

STRIX Phase 4.9.2 works **100% offline out of the box** for deterministic decoding, RSA, XOR, steganography, forensics, PCAPs, static RE, ELF mitigation triage, Web CTF artifact inspection, Knowledge Base search, Dashboard, Visual Brain, and writeup generation.

Add API keys **only if** you want optional **AI-ASSISTED MODE** (natural-language challenge explanation, interactive `ask`/`explain` Q&A, and AI planning commentary).

### 3.1 Create Your Private Local Key File
```bash
cp config/api_keys.env.example config/api_keys.env
chmod 600 config/api_keys.env
```
`config/api_keys.env` is gitignored so your credentials are never pushed to GitHub.

### 3.2 Add Only the Free/Student Keys You Want
Open `config/api_keys.env` in any editor (`nano config/api_keys.env`) and replace **only** the `YOUR_*_HERE` placeholder(s) for provider(s) you use. Leave unused lines untouched — **STRIX automatically skips untouched `YOUR_*_API_KEY_HERE` placeholders** and never treats them as real keys.

```env
# Example: enabling Groq + Google Gemini while leaving all others disabled
GROQ_API_KEY=gsk_your_real_student_key_here
GEMINI_API_KEY=AIza_your_real_student_key_here
NVIDIA_API_KEY=YOUR_NVIDIA_API_KEY_HERE
OPENROUTER_API_KEY=YOUR_OPENROUTER_API_KEY_HERE

# Multi-key rotation (optional, supported for NVIDIA, GEMINI, GROQ, OPENROUTER, OPENCODE, ORCAROUTER)
# GROQ_API_KEYS=key1,key2

# Keyless public Pollinations gateway (set to 0 for strict air-gapped offline operation)
POLLINATIONS_ENABLED=1

# Optional local GPT4Free server (disabled by default)
G4F_ENABLED=0
G4F_API_BASE=http://127.0.0.1:1337
```

### 3.3 Exact Supported AI Router Providers (14 Slots in `strix_router.py`)
| Provider | Environment Variable | Multi-Key Rotation | Student Notes |
|---|---|---|---|
| **Groq** | `GROQ_API_KEY` | Yes (`GROQ_API_KEYS`) | Free developer tier; fast Llama/Mixtral inference |
| **Google Gemini** | `GEMINI_API_KEY` | Yes (`GEMINI_API_KEYS`) | Free Google AI Studio tier via OpenAI-compat endpoint |
| **NVIDIA NIM** | `NVIDIA_API_KEY` | Yes (`NVIDIA_API_KEYS`) | Free NVIDIA Build credits |
| **OpenRouter** | `OPENROUTER_API_KEY` | Yes (`OPENROUTER_API_KEYS`) | Hosts multiple `:free` models |
| **OpenCode Zen** | `OPENCODE_API_KEY` | Yes (`OPENCODE_API_KEYS`) | Supported upstream Zen slot |
| **OrcaRouter** | `ORCAROUTER_API_KEY` | Yes (`ORCAROUTER_API_KEYS`) | Supported OrcaRouter gateway |
| **Cerebras** | `CEREBRAS_API_KEY` | No | High-speed inference endpoint |
| **Mistral** | `MISTRAL_API_KEY` | No | Mistral API gateway |
| **SambaNova** | `SAMBANOVA_API_KEY` | No | SambaNova Cloud endpoint |
| **GitHub Models** | `GITHUB_TOKEN` | No | GitHub Azure inference endpoint |
| **HuggingFace** | `HF_TOKEN` | No | HuggingFace Router inference |
| **Cohere** | `COHERE_API_KEY` | No | Cohere OpenAI-compat v1 endpoint |
| **Pollinations** | `POLLINATIONS_ENABLED=1` | Keyless | Public gateway; set `=0` for strict offline mode |
| **GPT4Free (g4f)** | `G4F_ENABLED=0` | Localhost opt-in | Points to `G4F_API_BASE` (`127.0.0.1:1337`) when `=1` |

> **Strict Offline Mode:** If you want zero external LLM calls even with the Router running, run:
> ```bash
> strix settings --mode offline
> ```
> Or set `POLLINATIONS_ENABLED=0` in `config/api_keys.env`.

---

## Step 4: Start Services & Verify Installation

Start the background Router (`:9092`), Web Dashboard (`:9095`), and Visual Brain (`:9096/brain`):

```bash
./start_strix.sh
./verify_install.sh
```
You should see **`RESULT: 11 passed, 0 failed`** (`8 passed` if services are not started yet).

### Custom / Non-Conflicting Ports (If Default Ports Are Already In Use)
If another service already uses `9092`, `9095`, or `9096`, `start_strix.sh` **never** kills foreign processes. Use auto-port selection or custom ports:
```bash
# Option A: Auto-pick free ports
STRIX_AUTO_PORT=1 ./start_strix.sh

# Option B: Specify custom isolated ports
STRIX_ROUTER_PORT=19092 STRIX_DASHBOARD_PORT=19095 STRIX_BRAIN_PORT=19096 ./start_strix.sh
```
Open in your browser:
- **Web Dashboard:** `http://127.0.0.1:9095/` (or your custom `STRIX_DASHBOARD_PORT`)
- **Visual Brain (CTF mode):** `http://127.0.0.1:9096/brain` (or your custom `STRIX_BRAIN_PORT`)
- **AI Router Health:** `http://127.0.0.1:9092/status`

Stop cleanly anytime with:
```bash
./stop_strix.sh
```

---

## Step 5: Running Your First CTF Challenges

### 5.1 Interactive STRIX Terminal (Beginner Recommended)
```bash
./bin/strix
```
Inside STRIX, simply type:
```text
Start CTF challenge
```
Follow the guided prompt to supply any combination of:
- Challenge title & description
- Optional category hint (or press Enter for automatic multi-signal classification)
- Challenge file paths (`pcap`, `png`, `wav`, `zip`, `pdf`, `db`, `.pyc`, `.js`, `.c`, ELF binary, or multiple files together)
- Pasted encoded data or ciphertext (offline challenges **never** require a URL)
- Optional authorized training lab URL (e.g., an exercise URL on `https://strix-web-security-lab.onrender.com/`)
- Expected flag prefix (`CTF`, `flag`, `picoCTF`, `HTB`, `THM`, `ACADEMY`, etc.)

### 5.2 Run the Built-In 6-Challenge Offline Practice Pack
```bash
./bin/strix practice
```

### 5.3 Direct CLI Examples (Learning Modes & Investigation Profiles)
```bash
# Guided Mode + Standard Profile on a Cryptography file
./bin/strix ctf \
  --title "Layered Cipher" \
  --artifact ./cipher.txt \
  --learning-mode guided \
  --profile standard \
  --flag-prefix CTF

# Practice Mode + Deep Profile on an Insane/Titan Multi-File Challenge
./bin/strix ctf \
  --title "Multi-File PEM RSA & RC4" \
  --artifact ./pubkey.pem \
  --artifact ./cipher.txt \
  --learning-mode practice \
  --profile deep \
  --difficulty Insane \
  --expected-sha256 <optional_blind_sha256>

# Analysis Mode on an Authorized Training Lab URL
./bin/strix ctf \
  --title "Authorized Web Lab" \
  --url "https://strix-web-security-lab.onrender.com/c/LAB-001/" \
  --learning-mode analysis \
  --profile deep
```

### Learning Modes & Investigation Profiles
- **Learning Modes (`--learning-mode`):**
  - `guided` *(default)* — Full educational walkthrough: explains objective, method rationale, observations, remediation, and step-by-step hints.
  - `practice` — Progressive non-spoiler hints so students solve puzzles actively before viewing full solutions.
  - `analysis` — Concise technical evidence ledger, provenance, and candidate verification output.
- **Investigation Profiles (`--profile`):**
  - `quick` — Fast deterministic triage (`25s` / `2 rounds` budget; skips heavier sweeps).
  - `standard` *(default)* — Balanced multi-stage hypothesis revision (`60s` / `4 rounds` budget).
  - `deep` — Deep multi-stage correlation across web APIs, archives, XOR, RSA, LSBs, and companion files (`120s` / `6 rounds` budget).

Change defaults persistently via:
```bash
./bin/strix settings --learning-mode practice --profile deep --flag-prefix CTF
```

---

## Key Capabilities & Honest Scope

| Category | Automated & Static Capabilities in Phase 4.9.2 |
|---|---|
| **Encoding & Classical Crypto** | Recursive multi-layer decoding (`Base64`/`64URL`/`32`/`16`/`85`, `Hex`, `URL`, `HTML`, `Binary`, `Octal`, `Decimal`, `Morse`, `Reverse`), `ROT13`/`ROT47`, `Caesar 1..25`, `Atbash`, `Rail-Fence`, `Vigenère` crib + ETAOIN column solver |
| **Modern Educational Crypto** | Single-byte & repeating-key XOR crib-drag (with strict anti-hallucination decoy guards), weak RSA (`e=3` root, **PEM ASN.1 DER pubkey extraction**, **Hastad broadcast `e=3`**, Fermat close primes, Wiener small-`d`, Pollard rho, common modulus), multi-file **RC4 / XOR / ZIP-password** correlation |
| **Web Security (Scoped Labs)** | Cookie & header forensics (URL+B64), `robots.txt` + linked JS route crawling, `/openapi.json` hidden API discovery, bounded `/graphql` introspection audit, **JWT `alg=none` & weak `HS256` secret audit** (incl. companion config secrets), `.js.map` source maps, `atob(...)` extraction, CORS/cache/debug header inspection, per-challenge anonymous cookie jar isolation |
| **Digital Forensics & Network** | Disguised magic-byte detection, nested **ZIP -> GZIP -> ZIP/XOR/B64** extraction, PNG/JPEG EOF carving, TAR, PDF streams/metadata, SQLite all-table inspection, `.git` history audit, pure-Python PCAP/PCAPNG parser + optional `tshark` |
| **Steganography** | Zero-width Unicode (`U+200B/200C/200D`), whitespace binary, PNG `tEXt`/`zTXt`/`iTXt` chunks + decoy filtering, multi-channel image LSB (`RGB`/`R`/`G`/`B`/`BGR`), WAV audio LSB |
| **Static RE & Binary Triage** | Python `.pyc` disassembly (zero execution), JS `fromCharCode`/`atob`/hex-escapes, C/Python XOR & byte-shift array recovery, safe static ELF mitigation profiling (`NX`/`PIE`/`Canary`/`RELRO`, dangerous imports, `win`/`flag` symbols), De Bruijn `cyclic` offsets |
| **Flag Verification Integrity** | Strictly separates **`VERIFIED`** (confirmed via blind SHA-256 hash, callback, or authorized validator endpoint) from **`CANDIDATE`** (regex/evidence match without independent oracle), **`INVALID`** (decoys or cross-workspace session mismatch), and **`NOT_FOUND`**. Never fabricates flags or auto-submits to external competitions. |

---

## Troubleshooting Quick Checks

| Issue | Fix |
|---|---|
| `start_strix.sh` warns port `9092`/`9095`/`9096` is busy | Run `STRIX_AUTO_PORT=1 ./start_strix.sh` or set custom `STRIX_ROUTER_PORT`, `STRIX_DASHBOARD_PORT`, `STRIX_BRAIN_PORT` |
| `verify_install.sh` checks wrong port when STRIX is on custom ports | Pass the same env ports: `STRIX_ROUTER_PORT=19092 STRIX_DASHBOARD_PORT=19095 STRIX_BRAIN_PORT=19096 ./verify_install.sh` |
| AI Router falls back to Offline mode | Check `config/api_keys.env` has a valid non-placeholder key (not `YOUR_*_HERE`), then run `./stop_strix.sh && ./start_strix.sh` |
| Offline challenge wants zero external calls | Set `POLLINATIONS_ENABLED=0` in `config/api_keys.env` or run `./bin/strix settings --mode offline` |
| Run automated tests | Run `.venv/bin/pytest -v tests/` (`25 passed`) |

---

## Documentation Index

| Guide | Contents |
|---|---|
| [BEGINNER_SETUP_GUIDE.md](./BEGINNER_SETUP_GUIDE.md) | Detailed walkthrough for first-time students, `"Start CTF challenge"`, and dashboard navigation |
| [CTF_COMMANDS_A_TO_Z.md](./CTF_COMMANDS_A_TO_Z.md) | Complete CLI flags, interactive commands, Dashboard endpoints, Visual Brain & `strix-ctf` reference |
| [AUTHORIZED_USE.md](./AUTHORIZED_USE.md) | Scope enforcement, non-offensive policy, and ethical CTF competition rules |
