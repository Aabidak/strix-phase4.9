# Authorized Educational & CTF Use Policy

**STRIX Hybrid CTF V1** (`V1.0.0` · Technical ID: `Strix_Hybrid-CTF_V1`) is built strictly for:
- Classroom cybersecurity education and university workshops.
- Sanctioned Capture-The-Flag (CTF) competitions and local training labs (for example localhost web labs, picoCTF, Hack The Box, TryHackMe, OWASP Juice Shop, DVWA, and the built-in 6-challenge offline Practice Pack via `sctf practice`).
- Defensive learning, static artifact analysis, independent flag verification, and security engineering education.

## Rules of Engagement

1. **Explicit Authorization Required:** Only target files, local containers, repositories, or URLs that you own or have explicit written permission to assess.
2. **Authorization Modes & Scope Isolation:** Pass `--auth-mode {operator,strict,lab}` when targeting authorized lab URLs (`--auth-mode lab` / `--lab-mode` restricts targets strictly to loopback and RFC1918 private addresses; `--passive-only` disables active probing completely).
3. **Localhost-Only Services:** All V1 background services bind exclusively to `127.0.0.1` — AI Router `:9192`, Dashboard `:9195`, and Visual Brain `:9196`. Nothing is exposed to the public internet, and reserved Enterprise ports (`9092`, `9095`, `9096`) are explicitly refused.
4. **Fail-Closed Private Evidence:** Sensitive admin evidence endpoints such as `/api/admin/ctf/private-evidence?reveal=1` return **HTTP `401`** by default unless an explicit operator token is configured. Session writeups mask sensitive values by default.
5. **Safe Static Inspection:** Reverse engineering, binary triage, and script analysis inspect ELF/PE/JS/Python artifacts **statically without executing untrusted challenge binaries on your host**.
6. **Private Credential Hygiene:** Never commit real API keys, tokens, or private session evidence to Git. Configure optional provider keys exclusively via `sctf keys`, which writes atomically to gitignored `config/api_keys.env` (`chmod 600`) and never prints raw key values. Untouched `YOUR_*_HERE` placeholders are automatically skipped.
7. **Directory Mounting Safety:** When launching `sctf` from your home directory (`~`), choose **`Skip`** at the `Mount working directory?` prompt so your entire home folder is not mounted writable inside the sandbox. Only choose **`Mount`** inside a small dedicated challenge folder.
