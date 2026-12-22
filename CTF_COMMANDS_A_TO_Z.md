# STRIX Hybrid CTF V1 (`V1.0.0`) — Complete Commands & API Reference (A to Z)

**Technical ID:** `Strix_Hybrid-CTF_V1` · **Release:** `V1.0.0` · **Authorized Use:** [AUTHORIZED_USE.md](AUTHORIZED_USE.md)

---

## 1. Daily Global Commands (`sctf`)

After running `./setup.sh` once, `sctf` works from any folder (installed in `~/.local/bin/sctf`):

| Command | Action |
|---|---|
| `sctf` | Auto-starts services if needed, prompts for an operator-defined session name, and launches the native interactive TUI |
| `sctf --session <NAME>` | Starts or resumes a named session directly (`~/Desktop/Strix_Hybrid-CTF_V1/<NAME>/`) |
| `sctf -t <URL>` | Analyzes an authorized CTF lab URL |
| `sctf --workspace-file <FILE>` | Copies a local challenge artifact safely into `/workspace` (original stays untouched) |
| `sctf keys` | Interactive 14-provider API key menu (hidden input, atomic `chmod 600` save, auto-reloads Router) |
| `sctf keys status` | Shows configured vs unset providers (never prints raw API keys) |
| `sctf keys set <provider> <val>` | One-line key setter (e.g., `sctf keys set gemini <KEY>`, `sctf keys set ollama on`) |
| `sctf keys clear <provider>` | Resets a provider entry back to its `YOUR_*_HERE` placeholder |
| `sctf ui` / `sctf status` | Ensures services are up and displays live HTTP status & URLs (`:9195`, `:9196/brain`, `:9192/status`, `:9192/tokens/ui`) |
| `sctf practice [--dir <DIR>]` | Generates & runs the built-in 6-challenge offline CTF practice pack (`6/6 VERIFIED`, zero API keys required) |
| `sctf doctor` / `sctf verify` | Runs the 16-check installation health doctor (`verify_install.sh`) |
| `sctf start` / `sctf stop` / `sctf restart` | Starts, safely stops (PID-scoped), or restarts local services (`:9192`, `:9195`, `:9196`) |
| `sctf --help` | Prints the beginner `sctf` cheat sheet |
| `sctf --full-help` | Prints the complete native `bin/strix --help` CLI reference |

---

## 2. Native `bin/strix` Flags, Subcommands & TUI Shortcuts

All flags below work directly with `sctf` (or `~/strix-ctf/bin/strix`):

### Common Flags

| Flag | Purpose |
|---|---|
| `--session <NAME>` | Operator-defined session name independent of any target URL |
| `-t, --target <TARGET>` | Authorized URL, localhost lab, repo, directory, domain, or IP (repeatable) |
| `--target-list <PATH>` | Text file with one authorized target per line |
| `--ctf-category <cat>` | Hint category: `web`, `crypto`, `forensics`, `rev`, `pwn`, `misc`, `network`, `osint` |
| `--workspace-file <PATH[:DEST]>` | Copy a local artifact safely into `/workspace` |
| `--instruction "<text>"` | Inline plain-English challenge instructions or study goal |
| `--instruction-file <PATH>` | Load detailed instructions from a file |
| `--skills <names>` / `--skills-dir <PATH>` | Override auto-skill selection or attach extra custom skills directories |
| `--desktop-dir <DIR>` | Override OS Desktop root for session writeups |
| `--auth-mode {operator,strict,lab}` | Authorization boundary (`lab` restricts to loopback/RFC1918; `--strict-auth` / `--lab-mode` shorthands) |
| `--passive-only` | Read-only analysis, offline KB lookup & reporting only (no active probing) |
| `--fresh` / `--rerun <ids>` | Start a fresh run ID or rerun specific methodology IDs |
| `-n, --non-interactive` | Run headless without TUI and exit on completion |
| `--max-budget <USD>` / `--max-turns <N>` | Hard spending or turn caps |
| `-r [RUN_NAME]` | Resume a prior named run |
| `--ctf, --ctf-mode` | Ensure isolated CTF Intelligence MCP servers stay mounted |
| `--live-tokens` | Launch a companion live token monitor alongside the run |
| `--report` | Rebuild session Markdown, HTML, PDF & Evidence Manifests |

### Subcommands

```bash
sctf tokens [--once|--json|--reset]   # Inspect live AI token usage & throughput
sctf pause                            # Pause an active run from another terminal
sctf resume [RUN_NAME]                # Resume a paused or prior run
sctf settings                         # Open interactive Settings & Control Center
sctf view [RUN_NAME]                  # Inspect a completed or active session
sctf completions <bash|zsh|fish>      # Generate shell tab completion
```

### Interactive TUI Shortcuts

| Shortcut | Action |
|---|---|
| `F2` | Open live floating **Settings** panel |
| `F9` | **Pause / Resume** active run in-place (`0` tokens consumed while paused) |
| `Ctrl+C` | Exit the terminal UI cleanly |

### Quick Usage Examples

```bash
# Authorized localhost web lab
sctf --session Web_Practice_01 -t http://127.0.0.1:8080/labs/LAB-001 --ctf-category web --auth-mode lab

# Offline artifact analysis (crypto / forensics / stego / RE / pwn / PCAP)
sctf --session Crypto_Practice --ctf-category crypto --workspace-file ./cipher.txt \
  --instruction "Explain every decoding step clearly and verify any candidate flag"

# Passive knowledge-base study mode
sctf --session Study_Notes --passive-only --instruction "Explain JWT alg confusion defenses using the offline KB"
```

---

## 3. Localhost HTTP Endpoints (`127.0.0.1` Only)

Default ports are strictly isolated from Enterprise ports (`9092`, `9095`, `9096` are explicitly refused).

| Service | Endpoint | Purpose |
|---|---|---|
| **AI Router (`:9192`)** | `GET http://127.0.0.1:9192/health` | Liveness health check (`HTTP 200`) |
| **AI Router (`:9192`)** | `GET http://127.0.0.1:9192/status` | 14-provider router pool, readiness & model status |
| **AI Router (`:9192`)** | `GET http://127.0.0.1:9192/tokens/ui` | Live browser token usage & latency monitor |
| **AI Router (`:9192`)** | `GET http://127.0.0.1:9192/v1/models` | OpenAI-compatible active model catalogue |
| **Dashboard (`:9195`)** | `GET http://127.0.0.1:9195/` | Unified STRIX Hybrid CTF Dashboard (`11` themes, `6` Architecture Explorer modes) |
| **Dashboard (`:9195`)** | `GET http://127.0.0.1:9195/health` | Dashboard health check (`HTTP 200`) |
| **Dashboard (`:9195`)** | `GET http://127.0.0.1:9195/api/observability/health` | Observability & subsystem health snapshot |
| **Dashboard (`:9195`)** | `GET http://127.0.0.1:9195/api/ctf/overview` | V1.0.0 product metadata, session counts & verification totals |
| **Dashboard (`:9195`)** | `GET http://127.0.0.1:9195/api/docs/library` | Documentation Studio archive & report library (`GET /api/docs/templates` for templates) |
| **Dashboard (`:9195`)** | `GET http://127.0.0.1:9195/api/admin/ctf/private-evidence?reveal=1` | **Fail-closed** admin evidence endpoint (`HTTP 401` by default) |
| **Visual Brain (`:9196`)** | `GET http://127.0.0.1:9196/brain` | Live 60 FPS Visual Brain UI (`18` layouts) |
| **Visual Brain (`:9196`)** | `GET http://127.0.0.1:9196/health` | Visual Brain health check (`HTTP 200`) |
| **Visual Brain (`:9196`)** | `GET http://127.0.0.1:9196/api/brain/ctf` | Read-only live CTF Brain summary (masked flags, active session) |
| **Visual Brain (`:9196`)** | `GET http://127.0.0.1:9196/api/brain/graph?mode=ctf` | Full CTF Graph JSON (nodes, edges, specialists, MCP tools, evidence) |

*(Override defaults with `STRIX_CTF_ROUTER_PORT`, `STRIX_CTF_DASHBOARD_PORT`, `STRIX_CTF_BRAIN_PORT`, or start with `STRIX_AUTO_PORT=1 ./start_strix_ctf.sh`.)*

---

## 4. Desktop Session Output & 7 Verification States

Session writeups save automatically with `0700` directory / `0600` file permissions:

```text
~/Desktop/Strix_Hybrid-CTF_V1/
└── <SESSION_NAME>/
    ├── Challenge1_<ActualAgentName>.md
    ├── Session_Summary.md
    ├── Session_Report.html
    ├── Session_Report.pdf
    ├── Evidence_Manifest.json
    └── evidence/
        └── verification_ledger.jsonl
```

**Verification states (`proposer != verifier`):** `SOLVED_VERIFIED` · `CANDIDATE` · `INCONCLUSIVE` · `PARTIAL` · `INVALID` · `BLOCKED` · `INTERRUPTED`.

---

## 5. Lifecycle, Setup & Test Scripts

```bash
./setup.sh                            # One-time permanent setup (.venv, strix.real SHA-256, 0600 configs, sctf link, services)
./start_strix_ctf.sh                  # Start Router (:9192), Dashboard (:9195), Visual Brain (:9196/brain)
./stop_strix_ctf.sh                   # PID-scoped safe service stopper (never touches Enterprise or foreign PIDs)
./verify_install.sh                   # 16-check health doctor (same as: sctf doctor)
.venv/bin/python -m pytest -q         # Run full automated regression suite (205 tests)
```
