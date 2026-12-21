# STRIX Phase 4.9.2 — Complete Portable CTF Edition

**STRIX Phase 4.9.2** is a complete, portable, unified **STRIX** application built on the **Phase 4.9 architecture** and tailored for authorized Capture-The-Flag (CTF) competitions and cybersecurity education.

Instead of disconnected scripts, it delivers one cohesive STRIX workflow combining:
- **Interactive STRIX Terminal (`strix`)** with natural `"Start CTF challenge"` workspace entry
- **10-Step Guided CTF Workspace & 6-State TODO Plan** (`PENDING` · `RUNNING` · `COMPLETED` · `BLOCKED` · `FAILED` · `VERIFIED`)
- **12 Dedicated CTF Specialists** (`CTF-00` Coordinator through `CTF-11` Flag Verifier)
- **Web Dashboard (`:9095`)** with integrated CTF Workspace launcher, KB search, Tool Intelligence, and Settings
- **Functional Visual Brain (`:9096/brain`)** rendering real live workspace, category, specialist, TODO DAG + dependency, method, tool, KB, evidence, and flag-verification state (zero decorative fake nodes)
- **Dual Operating Profiles:** **OFFLINE MODE** (100% deterministic local CTF analysis, zero API keys required) and **AI-ASSISTED MODE** (optional local AI Router `:9092` with model selection & graceful error recovery)
- **9,425-Document Offline Security Knowledge Base** (`knowledge-base/strix_kb.db`), Tool Registry, 4 Phase 4.9 MCP Servers, and Reproducible Aligned Writeups (`.md` / `.html` / `.json`)

---

## Quick Start (3 Commands)

```bash
git clone https://github.com/Aabidak/strix-phase4.9.git
cd strix-phase4.9
./install.sh
```

Launch STRIX and start your first CTF workspace:

```bash
strix
# Inside STRIX, type:
#   Start CTF challenge
```

Start the local Web Dashboard (`:9095`), Visual Brain (`:9096/brain`), and AI Router (`:9092`):

```bash
./start_strix.sh
./verify_install.sh
# Stop cleanly anytime:
./stop_strix.sh
```

---

## Operating Profiles: OFFLINE MODE vs. AI-ASSISTED MODE

Both profiles use the **exact same STRIX terminal, CTF workspace, Dashboard, and Visual Brain**:

| Capability | OFFLINE MODE *(Default — Zero API Keys)* | AI-ASSISTED MODE *(Optional API Key in `config/api_keys.env`)* |
|---|---|---|
| Interactive `strix` terminal & `"Start CTF challenge"` workspace | ✅ Full | ✅ Full |
| Offline challenges without a target URL (files, pasted data, source, PCAP) | ✅ Full | ✅ Full |
| 10-step investigation, 6-state TODO DAG & persistent sessions (`sessions` / `resume`) | ✅ Full | ✅ Full |
| 20 integrated deterministic CTF strategies (Crypto/RSA/XOR, Stego, Forensics, PCAP, Static RE, ELF Triage, Authorized Local Web Lab) | ✅ Full | ✅ Full |
| Dynamic 9,425-doc Knowledge Base (`strix_kb.db`) + Tool Registry + 4 MCP interfaces | ✅ Full | ✅ Full |
| Flag Intelligence (confirmed vs unverified candidate distinction, blind SHA-256 verification) | ✅ Full | ✅ Full |
| Live Dashboard (`:9095`), Functional Visual Brain (`:9096/brain`) & aligned `.md`/`.html`/`.json` writeups | ✅ Full | ✅ Full |
| Natural-language LLM challenge explanation, planning guidance & custom `ask` Q&A via Router (`:9092`) | ❌ Requires API key *(falls back gracefully to structured playbook + KB hints)* | ✅ Full *(with model selection & automatic Offline recovery on error)* |

---

## Available vs. Unavailable Capabilities (Honest Phase 4.9.2 Scope)

| Domain | ✅ Available in Phase 4.9.2 | ❌ Not Included (Intentionally Excluded or Requires Manual Analysis) |
|---|---|---|
| **Cryptography** | Recursive 6-layer decoding (Base64/64URL/32/16/85, Hex, URL, HTML, Binary, Octal, Decimal, Morse, Reverse), ROT13/47, Caesar, Atbash, Rail-Fence, single-byte & repeating-key XOR crib-drag, Vigenère cribs, Weak RSA (small-`e` root, Fermat, Wiener, Pollard rho, common modulus) | Lattice/Coppersmith, AES padding-oracle automation, Elliptic Curve (ECC), custom PRNG attacks |
| **Steganography** | Zero-Width Unicode (`U+200B/200C/200D`), trailing whitespace, PNG chunks (`tEXt`, zlib `zTXt`, `iTXt`, EOF), multi-channel PNG/BMP LSB (`RGB`/`R`/`G`/`B`/`BGR`), WAV audio LSB, EXIF metadata | Password-cracking `steghide`, visual audio spectrograms, custom JPEG DCT stego |
| **Forensics & Network** | Magic-byte mismatch detection, EOF carving, ZIP/GZIP/TAR/DOCX/PDF `FlateDecode` streams, SQLite dumps, `.git` commit history, pure-Python PCAP/PCAPNG parser + optional `tshark` | Full Volatility RAM forensics, brute-forcing encrypted archives |
| **Reverse Engineering & Pwn** | Static `.pyc` bytecode disassembly, JS `String.fromCharCode`/`atob`/byte-array deobfuscation, safe static ELF inspection (`NX`/`PIE`/`Canary`/`RELRO`, unsafe imports, `win`/`flag` symbols), De Bruijn `cyclic` offsets | Arbitrary host binary execution, live GDB exploitation, automated ROP/heap exploit synthesis, symbolic execution (`angr`/`z3`) |
| **Web CTF (Authorized Local Labs)** | Bounded HTTP header/cookie/HTML/JS/endpoint audit (`/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`, etc.) + JWT decoding & claim warnings strictly within explicit `allowed_origins` | Autonomous offensive attacks against external systems; multi-step active exploit chaining |
| **Architecture Scope** | Complete Phase 4.9.2 portable CTF edition (Terminal, Router, Dashboard, Visual Brain, 4 MCP servers, 9,425-doc KB) | Proprietary post-Phase-4.9 enterprise engines (e.g., Phase 8.x multi-agent AG-12 verifier, Mobile-300 iOS/Android, 20-MCP enterprise ecosystem, Enterprise Report Designer) |

---

## Documentation

| Guide | Contents |
|---|---|
| [BEGINNER_SETUP_GUIDE.md](./BEGINNER_SETUP_GUIDE.md) | Step-by-step installation, first `"Start CTF challenge"` walkthrough, optional free API keys & troubleshooting |
| [CTF_COMMANDS_A_TO_Z.md](./CTF_COMMANDS_A_TO_Z.md) | Complete reference for `strix` interactive & CLI commands, Dashboard APIs, Visual Brain, and `strix-ctf` helpers |
| [AUTHORIZED_USE.md](./AUTHORIZED_USE.md) | Authorized educational labs & ethical CTF competition policy |
