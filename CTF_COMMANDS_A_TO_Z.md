# STRIX Phase 4.9.2 — Complete Commands & API Reference (A to Z)

---

## 1. Main Unified `strix` Application (Interactive Terminal)

Launch the full STRIX Phase 4.9.2 interactive workspace:

```bash
strix
# Or launch straight into the guided CTF Workspace:
strix --ctf
```

### Commands Inside `strix>`

| Command | Action |
|---|---|
| `Start CTF challenge` | Enters the guided 10-step CTF Workspace (files, pasted data, source, PCAP, or optional authorized lab URL — offline challenges require no URL) |
| `todo` / `tasks` | Displays current workspace TODO DAG with states (`PENDING`, `RUNNING`, `COMPLETED`, `BLOCKED`, `FAILED`, `VERIFIED`) and dependencies |
| `evidence` | Lists SHA-256 sealed evidence items collected during analysis |
| `flags` | Shows **Confirmed (`VERIFIED`)** vs **Unverified (`CANDIDATE`)** vs **Rejected (`INVALID`)** flags |
| `explain` / `hint` | Shows progressive hints, KB links, AI explanation (if active), or clear reasons why a challenge is incomplete |
| `ask <question>` | Interactive Q&A about the active challenge (AI-assisted via `:9092`, with graceful Offline fallback) |
| `report` | Displays aligned Markdown, HTML & JSON writeup paths and preview |
| `sessions` | Lists all persisted CTF workspace checkpoints |
| `resume <workspace_id>` | Resumes any saved CTF workspace |
| `practice` | Runs the built-in 6-challenge offline training pack inside full CTF Workspaces |
| `kb <query>` | Searches the 9,425-document offline Security Knowledge Base (`strix_kb.db`) |
| `tools` | Shows installed vs missing host tools plus built-in pure-Python analyzers |
| `mcp` | Shows Phase 4.9 MCP server interfaces (`strix-ctf`, `strix-kb`, `strix-tool-intel`, `strix-live-intel`) |
| `mode [auto\|offline\|ai]` | Displays or switches Operating Profile (`OFFLINE MODE` vs `AI-ASSISTED MODE`) |
| `models [select <name>]` | Inspects AI Router (`:9092`) ready models or sets preferred model |
| `settings [set <k> <v>]` | Views or persists settings in `config/settings.json` |
| `resources` / `health` / `status` | Live CPU, RAM, disk, service health, KB & mode telemetry |
| `start` / `stop` | Starts or stops local STRIX services (`:9092`, `:9095`, `:9096/brain`) |
| `dashboard` / `brain` | Prints exact localhost URLs for Dashboard and Visual Brain |
| `help` / `exit` | Shows help or exits STRIX cleanly |

---

## 2. Direct Non-Interactive `strix` CLI Commands

```bash
strix --version
strix status [--json]
strix ctf --title "Layered Cipher" --artifact cipher.txt [--flag-prefix picoCTF] [--expected-sha256 <hex>] [--json]
strix ctf --title "Inline Decode" --inline "Q1RGe2V4YW1wbGV9"
strix ctf --title "Authorized Lab" --url http://127.0.0.1:8080/ --category web_exploitation
strix sessions [--json]
strix kb "JWT signature verification"
strix models [--select <model_id>]
strix settings [--mode offline|ai|auto] [--flag-prefix CTF]
strix practice [--dir ./strix_ctf_practice] [--json]
strix tools | mcp | resources | start | stop
```

---

## 3. Web Dashboard & Visual Brain Endpoints (`127.0.0.1`)

| Endpoint | Purpose |
|---|---|
| `GET http://127.0.0.1:9095/` | Unified STRIX Dashboard (Skills, KB, Tool Intelligence, Settings & integrated `"Start CTF Challenge"` Workspace) |
| `GET http://127.0.0.1:9095/api/strix/system-status` | Live Operating Mode, Router/Dashboard/Brain health, KB docs, MCPs, CPU/RAM/disk, active workspace |
| `GET http://127.0.0.1:9095/api/ctf/workspaces` | List persisted CTF workspaces & progress |
| `POST http://127.0.0.1:9095/api/ctf/workspaces/start` | Launch a full 10-step CTF Workspace from HTTP/Browser |
| `GET http://127.0.0.1:9095/api/ctf/workspaces/{id}` | Detailed workspace state (TODO DAG, specialists, KB, evidence, flags) |
| `GET http://127.0.0.1:9095/api/ctf/workspaces/{id}/writeup` | Render generated HTML CTF writeup |
| `POST http://127.0.0.1:9095/api/ctf/workspaces/{id}/ask` | AI-assisted or offline structured Q&A |
| `GET http://127.0.0.1:9096/brain` | Functional Visual Brain UI (opens in live CTF mode) |
| `GET http://127.0.0.1:9096/api/brain/ctf` | Read-only live CTF Brain summary (masked flags, active workspace, specialists, tools) |
| `GET http://127.0.0.1:9096/api/brain/graph?mode=ctf` | Full CTF Graph JSON (workspace, category, specialists, TODO tasks + `depends_on`, KB, tools, evidence, flags) |
| `GET http://127.0.0.1:9092/status` | AI Router pool & model status |

---

## 4. Companion Direct Utility CLI (`strix-ctf`)

For quick one-line utilities outside the workspace, `strix-ctf` remains installed alongside `strix`:

```bash
strix-ctf decode <text-or-file>
strix-ctf inspect <file>
strix-ctf rsa --file rsa_params.txt
strix-ctf cyclic create 200
strix-ctf cyclic find 0x6161616b
strix-ctf playbook [web|crypto|forensics|stego|re|pwn|network|osint]
```

---

## 5. Lifecycle & Verification Scripts

```bash
./install.sh                                      # Portable isolated install
./start_strix.sh                                  # Start Router (:9092), Dashboard (:9095), Visual Brain (:9096/brain)
./verify_install.sh                               # 11-check integrated health doctor
./stop_strix.sh                                   # Cleanly stop this installation's services
./.venv/bin/pytest -v tests/                      # Run all 18 regression + integrated workspace tests
```
