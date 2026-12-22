# 📖 STRIX Hybrid CTF V1 (`V1.0.0`) — Complete Commands & Flags Reference (A to Z)

This guide lists every command, flag, keyboard shortcut, helper script, dashboard URL, HTTP endpoint, and environment variable available once `./install.sh` is complete.

---

## 1. First-Time Launch Sequence (Right After `./install.sh`)

```bash
# 1. Load your API key(s) (optional; offline mode works with 0 keys)
cp api_keys.env.example api_keys.env
nano api_keys.env              # Replace YOUR_*_HERE for at least 1 provider
./setup_keys.sh                # Writes chmod 600 & reloads AI Router (:9192)

# 2. Reload shell PATH so `strix` & `sctf` work from any folder
source ~/.bashrc               # or: source ~/.zshrc

# 3. Start background services
#    On standard Linux (systemd):
systemctl --user start strix-ctf-router strix-ctf-dashboard strix-ctf-visual-brain
#    On WSL2 / non-systemd Linux:
~/strix-ctf/start_strix.sh

# 4. Run the 16-check health doctor (all should show [PASS])
~/strix-ctf/verify_install.sh

# 5. Confirm CLI version
strix --version
sctf --help
```

### Live Browser Dashboards (`127.0.0.1` Only)

| UI | URL | Purpose |
| :--- | :--- | :--- |
| **CTF Control Center** | `http://127.0.0.1:9195/` | Sessions, Findings, Evidence Assurance, v8 Intelligence, Architecture Explorer, `11` themes |
| **Report Designer Studio** | `http://127.0.0.1:9195/` → **Report Designer** tab | `10` customizable PDF/DOCX/MD templates + recorded PoCs |
| **Visual Brain Studio** | `http://127.0.0.1:9196/brain` | `18` real-time `60 FPS` visual layouts, agents, MCP tools & evidence graph |
| **AI Router Health** | `http://127.0.0.1:9192/health` | Provider status, latency, fallback chain (`GET /status` for full pool JSON) |
| **Live Token Dashboard** | `http://127.0.0.1:9192/tokens/ui` | Real-time token burn, tok/s, cache hit % & provider quotas |

*(Default ports `9192 / 9195 / 9196` are strictly isolated; Enterprise ports `9092 / 9095 / 9096` are explicitly refused.)*

---

## 2. All `strix` & `sctf` Subcommands (A–Z)

| Command | What It Does |
| :--- | :--- |
| `sctf` | Auto-starts services and launches the native STRIX TUI (prompts Project Name on scan start) |
| `sctf keys` | Interactive 14-provider API key menu (hidden input, `chmod 600`, auto-reloads Router) |
| `sctf keys status` | Shows configured vs unset providers (never prints raw API keys) |
| `sctf keys set <provider> <val>` | One-line setter (e.g., `sctf keys set gemini <KEY>`, `sctf keys set ollama on`) |
| `sctf keys clear <provider>` | Resets a provider entry back to its `YOUR_*_HERE` placeholder |
| `sctf practice [--dir <DIR>]` | Runs the built-in 6-challenge offline practice pack (`6/6 VERIFIED`, zero API keys needed) |
| `sctf ui` / `sctf status` | Ensures services are up and prints live HTTP codes & URLs (`:9195`, `:9196/brain`, `:9192`) |
| `sctf doctor` / `sctf verify` | Runs the 16-check installation health doctor (`verify_install.sh`) |
| `sctf start` / `stop` / `restart` | Starts, safely stops, or restarts isolated STRIX Hybrid CTF V1 services |
| `strix auth ...` | Manage model-subscription sign-in |
| `strix completions {bash,zsh,fish}` | Generate shell tab-completion script |
| `strix pause` | Pause a running session in-place from another terminal (`0` tokens burned) |
| `strix resume [RUN_NAME \| --latest]` | Resume a paused session in-place, or reopen a saved run with HUD & Desktop Sync |
| `strix scan <target>` | Start an authorized CTF/lab assessment directly against an explicit target |
| `strix scope-update <project_id> --reason "..."` | Authenticated mid-run scope update |
| `strix settings` (or `strix --settings`) | Open the Interactive Settings & Assessment Control Center |
| `strix tokens [--once \| --json \| --reset]` (or `-T`) | Live CLI token usage monitor on `:9192`, snapshot, or counter reset |
| `strix view [RUN]` | View a completed or running session |
| `strix -v` / `strix --version` | Print native STRIX binary version |
| `strix -h` / `strix --help` | Show complete native + STRIX Hybrid CTF V1 CLI flags (`sctf --full-help`) |

---

## 3. Complete `strix` Flags Reference (A–Z by Category)

### A. Session, Target, Instructions & Workspace Input

| Flag | Description |
| :--- | :--- |
| `--session <NAME>` | Operator-defined session name independent of target URL; saves to `~/Desktop/Strix_Hybrid-CTF_V1/<NAME>/` |
| `--desktop-dir <DIR>` | Override the default OS Desktop root for session writeups |
| `-t, --target <TARGET>` | Authorized target: URL, localhost lab, domain, IP, local directory, GitHub repo, or OpenAPI/Postman spec (repeatable) |
| `--target-list <PATH>` | Text file with one authorized target per line (ignores blank lines & `#` comments) |
| `--ctf-category <cat>` | Hint CTF domain: `web`, `crypto`, `forensics`, `rev`, `pwn`, `misc`, `network`, `osint` |
| `--instruction "<TEXT>"` | Inline custom instructions or learning goal |
| `--instruction-file <PATH>` | Load detailed instructions from a text/Markdown file |
| `--skills <CSV>` | Comma-separated skills to preload (overrides automatic `skill_selector.py` selection) |
| `--skills-dir <PATH>` | Extra custom skill directory (`<category>/<name>.md`); repeatable |
| `--workspace-file <SRC[:DEST]>` | Copy local challenge artifact(s) safely into sandbox `/workspace` (original stays unchanged) |

### B. Authorization, Scope & Safety Gates

| Flag | Description |
| :--- | :--- |
| `--auth-mode {operator,strict,lab}` | Authorization boundary: `operator` (default), `strict`, or `lab` (loopback/RFC1918 targets only) |
| `--operator-mode` / `--strict-auth` / `--lab-mode` | Shorthands for `--auth-mode` (conflicting flags fail closed) |
| `--passive-only` | Read-only analysis, offline KB lookup & reporting only — zero active probing |
| `--auth-profile <FILE>` | `chmod 600` JSON of synthetic test accounts (kept in memory only) |

### C. Operating Mode, Depth, Headless CI & Budget

| Flag | Description |
| :--- | :--- |
| `-m, --scan-mode {quick,standard,deep}` | Depth mode (`quick`, `standard`, or `deep`) |
| `--ctf` / `--ctf-mode` | Keep isolated CTF Intelligence MCP servers mounted (`strix-ctf-intelligence-node`, `strix-ctf-top100`) |
| `--scope-mode {auto,diff,full}` | Code-audit scope mode for repo/directory targets |
| `-n, --non-interactive` | Headless mode (no TUI; exits automatically on completion) |
| `--fail-on {critical,high,medium,low,info}` | Headless exit gate |
| `--max-budget <USD>` / `--max-turns <N>` | Hard spending or turn caps |

### D. Resume, Rerun, Reports & Telemetry

| Flag | Description |
| :--- | :--- |
| `-r, --resume [RUN_NAME]` | Open grouped Resume Browser or resume a named prior run (auto-restores bound `--session` Desktop folder & all 5 CTF MCP servers) |
| `--fresh` | Force a brand-new `run_id` without reusing prior phase state |
| `--rerun <IDS>` | Selectively rerun comma-separated methodology IDs |
| `--report` | Rebuild Markdown, HTML, PDF & Evidence Manifests without re-scanning |
| `--live-tokens` / `--token-monitor` | Open a companion live token monitor pane alongside your run |

### E. MCP Servers & Config Overrides

| Flag | Description |
| :--- | :--- |
| `--config <PATH>` | Alternate STRIX config JSON file |
| `--mcp-config <PATH>` | Override MCP servers JSON file |
| `--mcp-server <NAME>` / `--mcp-exclude <NAME>` | Explicitly enable or exclude a specific MCP server |

---

## 4. Live In-Scan Keyboard Shortcuts (Inside the STRIX HUD)

| Key | Action |
| :--- | :--- |
| **`F2`** *(or click **SETTINGS** on HUD bar)* | Open floating **Settings & Assessment Control Center** mid-run |
| **`F9`** *(or **`Esc`**)* | Instant in-place **PAUSE / RESUME** (HUD turns amber `PAUSED`, burns `0` tokens) |
| **`Ctrl+C`** | Exit the terminal UI cleanly |

---

## 5. Helper Scripts, API Endpoints & Service Management

| Script / Command | Purpose & Flags |
| :--- | :--- |
| `./install.sh` | 9-step one-command installer (`--no-sudo`, `--skip-venvs`, `--skip-core-venv`, `--skip-docker`, `--skip-systemd`, `--skip-shell-rc`) |
| `./setup_keys.sh [path/to/api_keys.env]` | Installs keys atomically (`chmod 600`) to `config/api_keys.env` & `router_keys.env` and reloads `:9192` |
| `~/strix-ctf/verify_install.sh` | 16-check health doctor (`sctf doctor`): binary, Dual KB, HUD meter URL, Router, Dashboard, Report Designer, v8 Intel, `401` fail-closed gate & Visual Brain |
| `~/strix-ctf/start_strix.sh` | Manual starter (`STRIX_AUTO_PORT=1` or custom `STRIX_CTF_*_PORT`) |
| `~/strix-ctf/stop_strix.sh` | Safe stopper for isolated `strix-ctf-*` systemd units & PID-scoped manual processes |
| `.venv/bin/python -m pytest -q` | Run full automated regression suite (`205` tests) |

### Key Verified HTTP Endpoints (`127.0.0.1` Only)

- **Router (`:9192`):** `GET /health` · `GET /status` · `GET /tokens` · `GET /tokens/ui` · `GET /v1/models`
- **Dashboard (`:9195`):** `GET /` · `GET /health` · `GET /api/observability/health` · `GET /api/ctf/overview` · `GET /api/docs/library` · `GET /api/docs/templates` · `GET /api/docs/designer/templates?thumbnails=false` · `GET /api/v8/intelligence/overview` · `GET /api/admin/ctf/private-evidence?reveal=1` (**`HTTP 401` fail-closed**)
- **Visual Brain (`:9196`):** `GET /brain` · `GET /health` · `GET /visual-brain/brain.js` · `GET /api/brain/ctf` · `GET /api/brain/graph?mode=ctf`
