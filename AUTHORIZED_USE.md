# Authorized Educational & CTF Use Policy

**STRIX Phase 4.9 (Portable CTF Student Edition)** is built strictly for:
- Classroom cybersecurity education and university workshops.
- Sanctioned Capture-The-Flag (CTF) competitions and local training labs (e.g., localhost web labs, picoCTF, Hack The Box, TryHackMe, OWASP Juice Shop, DVWA, and the built-in offline Practice Pack).
- Defensive learning, artifact analysis, and security engineering education.

## Rules of Engagement
1. **Explicit Authorization Required:** Only target files, local containers, or URLs that you own or have explicit written permission to test.
2. **Scope Isolation:** Network analysis in `strix-ctf` is disabled by default unless `--url` / `--allowed-origin` is explicitly provided, and all HTTP requests are strictly bounded by `CTFScopePolicy` and `CTFBudget`.
3. **Safe Static Inspection:** Reverse engineering and binary triage strategies inspect ELF/PE/`.pyc`/script files **statically without executing untrusted challenge binaries on your host**.
4. **Never Commit Secrets:** Keep personal API keys strictly inside gitignored `config/api_keys.env`.
