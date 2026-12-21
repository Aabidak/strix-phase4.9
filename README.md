# STRIX Phase 4.9 — Portable CTF Student Edition

**STRIX Phase 4.9 (CTF Student Edition)** is a portable, lightweight, educational Capture-The-Flag (CTF) workstation built from the **STRIX Phase 4.9.1** architecture (`12` dedicated CTF specialists `CTF-00`–`CTF-11`, `20` automated CTF solving strategies, `9,425`-document offline Security Knowledge Base, Skill/CTF Dashboard, Visual Brain, and Multi-Provider AI Router).

> **Works 100% offline with ZERO API keys required** for every built-in CTF solver, decoder, artifact inspector, RSA solver, cyclic pattern tool, offline 6-challenge Practice Pack, and writeup generator. Adding a free-tier LLM API key (Groq / Gemini / OpenRouter / NVIDIA) is completely optional.

---

## Quick Start (3 Commands)

```bash
git clone https://github.com/Aabidak/strix-phase4.9.git
cd strix-phase4.9
./install.sh
```

Verify your installation & solve the built-in 6-challenge offline Practice Pack:

```bash
./verify_install.sh
strix-ctf practice --verify --report ./my_writeups
```

Optional: Launch the local Web Dashboard (`:9095`), Visual Brain (`:9096/brain`), and AI Router (`:9092`):

```bash
./start_strix.sh
# Stop anytime with:
./stop_strix.sh
```

---

## CTF Capabilities Matrix (All 11 Categories)

| Category | Specialist | Built-In Automated Capabilities |
|---|---|---|
| **Web Exploitation** | `CTF-01` | Authorized HTTP headers/cookies/HTML comments/JS endpoint audit, `/robots.txt`, `/sitemap.xml`, `/.well-known/security.txt`, automatic JWT decoding & claim audit |
| **Cryptography** | `CTF-02` | Recursive 6-layer auto-decoder (Base64/64URL/32/16/85, Hex, URL, HTML, Binary, Octal, Decimal, Morse, Reverse, Atbash, ROT13/47, Caesar 1–25, Rail-Fence), single-byte & repeating-key XOR crib-drag, Vigenère crib breaker, Weak RSA suite (small-`e` root, Fermat, Wiener, Pollard rho, common modulus) |
| **Digital Forensics** | `CTF-03` | Magic-byte & disguised-extension detection, strings, EXIF, PNG/JPEG EOF trailer carving, ZIP/GZIP/TAR/DOCX/PDF `FlateDecode` stream extraction, SQLite DB dumps, `.git` history forensics |
| **Reverse Engineering** | `CTF-04` | Safe static ELF/PE inspection (`file`, `readelf`, `nm`, `strings`, `objdump` — zero host execution), Python `.pyc` bytecode disassembly, JS `String.fromCharCode` / `atob` / `\xNN` & C/Python byte-array XOR/shift deobfuscation |
| **Binary Exploitation (Pwn)** | `CTF-05` | Static ELF mitigation profiler (NX, PIE, Stack Canary, RELRO), unsafe libc import detection, `win`/`flag` symbol discovery, De Bruijn `cyclic create` & `cyclic find` (ASCII & hex LE/BE) |
| **Linux System** | `CTF-06` | Static inspection of Linux scripts, logs, configs, and permissions |
| **Network Analysis** | `CTF-07` | Pure-Python PCAP / PCAPNG packet & HTTP/DNS payload extractor (works even without `tshark`!) + `tshark` integration when installed |
| **Steganography** | `CTF-08` | Zero-Width Unicode (`U+200B`/`200C`/`200D`), trailing whitespace stego, PNG `tEXt`/`zTXt` (zlib)/`iTXt`/EOF chunks, multi-channel image LSB (`RGB`, `R`, `G`, `B`, `BGR`), and WAV audio PCM LSB |
| **OSINT & Metadata** | `CTF-09` | EXIF/GPS metadata, PDF author/creator/keywords, embedded emails, URLs, MD5 & SHA-256 indicator harvesting |
| **Programming / Misc** | `CTF-10` | Multi-layer decoding, artifact classification, and built-in offline CTF Playbook |
| **Flag Verification** | `CTF-11` | Multi-format flag extraction (`CTF{}`, `flag{}`, `picoCTF{}`, `HTB{}`, `THM{}`, custom `--flag-prefix`), blind SHA-256 verification oracle, decoy rejection, and aligned `.md`/`.html`/`.json` writeup export |

---

## Everyday Student Examples

```bash
# 1. Instant multi-layer decoder (Base64/Hex/ROT/XOR/JWT/Zero-Width/RSA)
strix-ctf decode "U1RSSVggUGhhc2UgNC45"
strix-ctf decode mystery_cipher.txt

# 2. Deep static artifact inspection (magic bytes, ELF checksec, PNG chunks, PCAP, EXIF)
strix-ctf inspect suspicious_file.bin

# 3. Autonomous CTF solver + aligned Markdown/HTML/JSON writeup export
strix-ctf solve --title "Crypto Challenge" --artifact cipher.txt --report ./writeups

# 4. Authorized local Web CTF challenge (e.g., localhost lab)
strix-ctf solve --title "Web Lab 1" --url http://127.0.0.1:8080/ --flag-prefix CTF --report ./writeups

# 5. Educational Weak-RSA solver
strix-ctf rsa --file rsa_params.txt

# 6. Pwn De Bruijn cyclic pattern & offset calculator
strix-ctf cyclic create 200
strix-ctf cyclic find 0x6161616b

# 7. Built-in offline CTF Playbook & Kali command cheat sheets
strix-ctf playbook crypto
strix-ctf playbook forensics

# 8. Generate & auto-verify the 6-challenge offline CTF Practice Pack
strix-ctf practice --dir ./ctf_practice --verify --report ./ctf_practice/writeups
```

---

## Documentation Guides

| Guide | What You Will Learn |
|---|---|
| [BEGINNER_SETUP_GUIDE.md](./BEGINNER_SETUP_GUIDE.md) | Step-by-step installation for Kali, Ubuntu, Debian & WSL2 + optional free API key setup + troubleshooting |
| [CTF_COMMANDS_A_TO_Z.md](./CTF_COMMANDS_A_TO_Z.md) | Complete A-to-Z reference of every `strix-ctf` command, flag, service script, and real CTF examples |
| [AUTHORIZED_USE.md](./AUTHORIZED_USE.md) | Ethical rules, authorized lab boundaries, and educational policy |

---

## Repository Structure

```text
strix-phase4.9/
├── bin/strix-ctf                 # Main Student CTF Workstation CLI
├── ctf/                          # Phase 4.9 CTF Intelligence Node (20 strategies)
│   ├── node.py                   # Autonomous 12-stage CTF solver orchestrator
│   ├── analyzer.py               # Artifact classification & strategy planner
│   ├── ctf_solvers_pro.py        # Pure-Python Crypto/RSA/Stego/Forensics/PCAP/Pwn/RE/Web/OSINT suite
│   ├── ctf_writeup_reporter.py   # Aligned Markdown, HTML & JSON CTF writeup exporter
│   ├── ctf_practice_pack.py      # Built-in 6-challenge offline Practice Pack generator
│   ├── ctf_playbook.py           # Offline CTF methodology & Kali command cheat sheets
│   ├── flag_engine.py            # Flag detector & blind SHA-256 validator
│   └── memory_store.py           # Isolated SQLite CTF memory & knowledge graph
├── knowledge-base/strix_kb.db    # Offline 9,425-document Security KB (OWASP, MITRE, CWE, Semgrep, Nuclei)
├── nexus/                        # Phase 4.9 Unified Brain, Dual KB & Visual Brain telemetry
├── visual_brain/                 # Interactive Visual Brain web UI (:9096/brain)
├── skill_dashboard.py            # Local Skill, CTF & KB Dashboard (:9095)
├── strix_router.py               # Optional Multi-Provider Free-Tier AI Router (:9092)
├── config/                       # Placeholder-only API & MCP configuration templates (zero secrets)
├── tests/                        # Automated 14-test CTF verification suite (pytest)
├── install.sh                    # One-command portable installer
├── start_strix.sh / stop_strix.sh# Localhost service launcher & stopper
└── verify_install.sh             # Automated installation & CTF health doctor
```

---

## License & Authorized Use

This repository is intended **strictly for authorized educational labs, college cybersecurity courses, and sanctioned Capture-The-Flag competitions**. See [AUTHORIZED_USE.md](./AUTHORIZED_USE.md).
