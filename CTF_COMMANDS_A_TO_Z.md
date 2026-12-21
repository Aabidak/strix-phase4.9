# STRIX Phase 4.9 — CTF Commands & Flags Reference (A to Z)

Every command, subcommand, flag, and practical CTF example in one place.

---

## 1. Core `strix-ctf` Subcommands Overview

| Subcommand | Purpose | Works Offline? |
|---|---|---|
| `strix-ctf solve` | Autonomous multi-specialist CTF challenge solver (`20` strategies) + writeup exporter | Yes (file challenges) / Localhost (web labs) |
| `strix-ctf decode` | Instant multi-layer encoding, cipher, JWT, XOR crib, Vigenère, Zero-Width & RSA decoder | Yes |
| `strix-ctf inspect` | Deep static artifact inspector (magic bytes, SHA-256, ELF checksec, PNG chunks, PCAP, EXIF) | Yes |
| `strix-ctf rsa` | Educational weak-RSA attack suite (small-`e`, Fermat, Wiener, Pollard rho, common modulus) | Yes |
| `strix-ctf cyclic` | De Bruijn cyclic pattern `create` & `find` for authorized local binary/Pwn practice | Yes |
| `strix-ctf practice` | Generates (and optionally auto-verifies) the 6-challenge offline CTF Practice Pack | Yes |
| `strix-ctf playbook` | Prints curated offline CTF checklists & Kali command cheat sheets by category | Yes |
| `strix-ctf status` | Shows CTF node status, projects, solved counts, and tool inventory | Yes |
| `strix-ctf tools` | Verifies installed vs missing optional Linux/Kali CTF tools | Yes |
| `strix-ctf knowledge` | Queries sanitized cross-challenge CTF lessons learned | Yes |
| `strix-ctf mode` | Checks or toggles CTF mode (`--enable` / `--disable`) | Yes |

---

## 2. `strix-ctf solve` — Full Flag Reference

```bash
strix-ctf solve --title "<Name>" [options]
```

| Flag | Description | Example |
|---|---|---|
| `--title <text>` *(required)* | Challenge name | `--title "Hidden Note"` |
| `--artifact <path>` *(repeatable)* | Challenge file or directory to analyze | `--artifact chal.png --artifact hint.txt` |
| `--url <http://...>` | Authorized CTF web URL | `--url http://127.0.0.1:8080/` |
| `--allowed-origin <origin>` | Additional authorized web origin | `--allowed-origin http://127.0.0.1:8080` |
| `--category-hint <cat>` | Hint one of the 11 CTF categories (`web_exploitation`, `cryptography`, `digital_forensics`, `reverse_engineering`, `binary_exploitation`, `linux_system`, `network_analysis`, `steganography`, `osint`, `programming_algorithmic`, `miscellaneous`) | `--category-hint cryptography` |
| `--description <text>` | Challenge prompt/description text | `--description "Check the cookies"` |
| `--flag-prefix <prefix>` | Custom competition flag prefix | `--flag-prefix picoCTF` |
| `--flag-format <regex>` | Custom regex flag pattern (repeatable) | `--flag-format 'MYCTF\{[^}]+\}'` |
| `--expected-sha256 <hex>` | Optional blind SHA-256 hash oracle for validation | `--expected-sha256 <64-hex>` |
| `--report <dir>` | Export aligned `.md`, `.html`, and `.json` writeups | `--report ./writeups` |
| `--project <id>` | Project namespace inside `ctf_projects/` | `--project COLLEGE-CTF-2026` |
| `--max-time <sec>` | Time budget in seconds (default: `60.0`) | `--max-time 90` |
| `--max-tools <n>` | Max external tool invocations (default: `20`) | `--max-tools 30` |
| `--max-http <n>` | Max HTTP requests (default: `20`) | `--max-http 25` |
| `--max-rounds <n>` | Max hypothesis revision rounds (default: `3`) | `--max-rounds 4` |

### Practical `solve` Examples

```bash
# Crypto challenge with custom flag prefix and Markdown/HTML writeup
strix-ctf solve --title "XOR Vault" --artifact cipher.txt --flag-prefix picoCTF --report ./writeups

# Forensics / PCAP capture
strix-ctf solve --title "Traffic Drop" --artifact capture.pcap --category-hint network_analysis --report ./writeups

# Steganography (PNG / WAV / Zero-Width text)
strix-ctf solve --title "Secret Pixel" --artifact mystery.png --category-hint steganography --report ./writeups

# Authorized local web lab
strix-ctf solve --title "Web Header Hunt" --url http://127.0.0.1:8080/ --category-hint web_exploitation --report ./writeups

# Static Reverse Engineering (.pyc / obfuscated JS / ELF binary — zero execution)
strix-ctf solve --title "Crackme JS" --artifact gatekeeper.js --category-hint reverse_engineering --report ./writeups
```

---

## 3. `strix-ctf decode` — Instant Multi-Layer Decoder

Automatically tests Base64, Base64URL, Base32, Base16/Hex, Base85, Ascii85, URL, HTML entities, Binary, Octal, Decimal ASCII, Morse, Reverse, Atbash, ROT13, ROT47, Caesar (1–25), Rail-Fence (2–7), single-byte & repeating-key XOR cribs, Vigenère cribs, JWT decoding, Zero-Width Unicode stego, Whitespace stego, and weak RSA parameters.

```bash
strix-ctf decode "Q1RGe2hlbGxvX3N0cml4fQ=="
strix-ctf decode ciphertext.txt --depth 6
strix-ctf decode "eyJhbGciOiJub25lIn0.eyJ1c2VyIjoiYWRtaW4ifQ."
```

---

## 4. `strix-ctf inspect` — Deep Static Artifact Inspector

Detects disguised file extensions (magic-byte mismatch), computes SHA-256, inspects ELF mitigations (`NX`, `PIE`, `Canary`, `RELRO`, dangerous libc imports, `win`/`flag` symbols), PNG chunks (`tEXt`/`zTXt`/`iTXt`/EOF), ZIP/GZIP/TAR/PDF/SQLite/Git/PCAP contents, and OSINT metadata.

```bash
strix-ctf inspect mystery_file.jpg
strix-ctf inspect ./vuln_binary
strix-ctf inspect ./repo_challenge_dir
```

---

## 5. `strix-ctf rsa` — Educational Weak-RSA Solver

Supports direct `(p, q)`, small-`e` exact k-th root (`m^e < n`), Wiener small-`d`, Fermat close-primes factorization, trial division + Pollard's rho, and Common Modulus `(n, e, c, e2, c2)`.

```bash
strix-ctf rsa --file rsa_params.txt
strix-ctf rsa --n 123456... --e 3 --c 987654...
strix-ctf rsa --n <N> --e 17 --c <C1> --e2 65537 --c2 <C2>
```

---

## 6. `strix-ctf cyclic` — De Bruijn Pattern Tool (Local Pwn Practice)

```bash
# Generate a 200-byte De Bruijn cyclic pattern
strix-ctf cyclic create 200

# Find offset from ASCII crash characters or hex register value (auto-handles LE/BE)
strix-ctf cyclic find baaa
strix-ctf cyclic find 0x6161616b
```

---

## 7. `strix-ctf playbook` & `strix-ctf practice`

```bash
# Show all categories or one specific category cheat sheet
strix-ctf playbook
strix-ctf playbook web
strix-ctf playbook crypto
strix-ctf playbook forensics
strix-ctf playbook stego
strix-ctf playbook re
strix-ctf playbook pwn
strix-ctf playbook network
strix-ctf playbook osint

# Generate the 6 offline challenges to practice manually
strix-ctf practice --dir ./my_practice

# Generate AND benchmark STRIX Phase 4.9 automatically against all 6 + export writeups
strix-ctf practice --dir ./my_practice --verify --report ./my_practice/writeups
```

---

## 8. Portable Service & Verification Scripts

| Script | What It Does |
|---|---|
| `./install.sh` | Creates `.venv`, installs dependencies, creates placeholder configs, installs `strix-ctf` |
| `./verify_install.sh` | Runs the automated health doctor (packages, KB, placeholder safety, CLI, 6/6 Practice Pack, optional live HTTP checks) |
| `./start_strix.sh` | Starts AI Router (`:9092`), Skill/CTF/KB Dashboard (`:9095`), and Visual Brain (`:9096/brain`) on `127.0.0.1` |
| `./stop_strix.sh` | Cleanly stops only this installation's background services |
| `./.venv/bin/pytest -v tests/test_phase49_ctf_suite.py` | Runs the complete 14-test automated CTF verification suite |
