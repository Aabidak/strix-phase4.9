#!/usr/bin/env python3
"""
STRIX Hybrid CTF V1 (V1.0.0) — Beginner-Friendly API Key Manager (`sctf keys`).

Safely manages ONLY $STRIX_CTF_HOME/config/api_keys.env (mode 0600, atomic write).
Never touches ~/.strix and never prints raw API key values.
"""
from __future__ import annotations

import getpass
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PROVIDERS: list[tuple[str, str, str, str]] = [
    ("gemini", "GEMINI_API_KEY", "Google Gemini", "Free tier recommended (gemini-2.5-flash)"),
    ("groq", "GROQ_API_KEY", "Groq", "Fast free tier recommended (openai/gpt-oss-120b)"),
    ("nvidia_nim", "NVIDIA_API_KEY", "NVIDIA NIM", "Free tier reasoning/coding models"),
    ("openrouter", "OPENROUTER_API_KEY", "OpenRouter", "Unified gateway + optional :free models"),
    ("ollama", "OLLAMA_ENABLED", "Local Ollama", "100% local offline AI (toggles on/off)"),
    ("openai", "OPENAI_API_KEY", "OpenAI", "Paid GPT models"),
    ("anthropic", "ANTHROPIC_API_KEY", "Anthropic", "Paid Claude models"),
    ("deepseek", "DEEPSEEK_API_KEY", "DeepSeek", "Reasoning & coding models"),
    ("mistral", "MISTRAL_API_KEY", "Mistral", "Open-weight & commercial models"),
    ("cerebras", "CEREBRAS_API_KEY", "Cerebras", "High-speed inference"),
    ("together", "TOGETHER_API_KEY", "Together AI", "Open-weight model hosting"),
    ("fireworks", "FIREWORKS_API_KEY", "Fireworks AI", "Fast open-weight inference"),
    ("huggingface", "HF_TOKEN", "Hugging Face", "HF Inference router token"),
    ("custom_openai", "CUSTOM_OPENAI_API_KEY", "Custom OpenAI-Compatible", "vLLM / LM Studio / university server"),
]

PLACEHOLDERS = {
    "GEMINI_API_KEY": "YOUR_GEMINI_API_KEY_HERE",
    "GROQ_API_KEY": "YOUR_GROQ_API_KEY_HERE",
    "NVIDIA_API_KEY": "YOUR_NVIDIA_API_KEY_HERE",
    "OPENROUTER_API_KEY": "YOUR_OPENROUTER_API_KEY_HERE",
    "OPENAI_API_KEY": "YOUR_OPENAI_API_KEY_HERE",
    "ANTHROPIC_API_KEY": "YOUR_ANTHROPIC_API_KEY_HERE",
    "DEEPSEEK_API_KEY": "YOUR_DEEPSEEK_API_KEY_HERE",
    "MISTRAL_API_KEY": "YOUR_MISTRAL_API_KEY_HERE",
    "CEREBRAS_API_KEY": "YOUR_CEREBRAS_API_KEY_HERE",
    "TOGETHER_API_KEY": "YOUR_TOGETHER_API_KEY_HERE",
    "FIREWORKS_API_KEY": "YOUR_FIREWORKS_API_KEY_HERE",
    "HF_TOKEN": "YOUR_HUGGINGFACE_TOKEN_HERE",
    "CUSTOM_OPENAI_BASE_URL": "YOUR_CUSTOM_OPENAI_BASE_URL_HERE",
    "CUSTOM_OPENAI_API_KEY": "YOUR_CUSTOM_OPENAI_API_KEY_HERE",
    "CUSTOM_OPENAI_MODEL": "YOUR_CUSTOM_OPENAI_MODEL_HERE",
    "OLLAMA_ENABLED": "0",
}


def resolve_home() -> Path:
    env_home = os.environ.get("STRIX_CTF_HOME", "").strip()
    if env_home:
        p = Path(env_home).expanduser().resolve()
    else:
        p = Path(__file__).resolve().parent.parent
    if "/.strix" in str(p) or str(p).rstrip("/").endswith(".strix"):
        raise SystemExit("[ERROR] Refusing to access protected Enterprise directory.")
    return p


def ensure_keyfile(home: Path) -> Path:
    cfg_dir = home / "config"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    keyfile = cfg_dir / "api_keys.env"
    example = cfg_dir / "api_keys.env.example"
    if not keyfile.is_file():
        if example.is_file():
            shutil.copy2(example, keyfile)
        else:
            lines = [f"{k}={v}" for k, v in PLACEHOLDERS.items()]
            keyfile.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.chmod(keyfile, 0o600)
    return keyfile


def is_placeholder(val: str) -> bool:
    v = val.strip().strip('"').strip("'")
    if not v:
        return True
    lo = v.lower()
    return any(tok in lo for tok in ("your_", "placeholder", "replace_with", "put_your", "change_me", "paste_your", "example", "<"))


def read_env_map(keyfile: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for ln in keyfile.read_text(encoding="utf-8", errors="ignore").splitlines():
        s = ln.strip()
        if not s or s.startswith("#") or "=" not in s:
            continue
        k, v = s.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def update_env_keys(keyfile: Path, updates: dict[str, str]) -> None:
    raw_lines = keyfile.read_text(encoding="utf-8", errors="ignore").splitlines()
    seen: set[str] = set()
    new_lines: list[str] = []
    for ln in raw_lines:
        s = ln.strip()
        if s and not s.startswith("#") and "=" in s:
            k = s.split("=", 1)[0].strip()
            if k in updates:
                new_lines.append(f"{k}={updates[k]}")
                seen.add(k)
                continue
        new_lines.append(ln)
    for k, v in updates.items():
        if k not in seen:
            new_lines.append(f"{k}={v}")

    fd, tmp_name = tempfile.mkstemp(dir=str(keyfile.parent), prefix=".keys_tmp_")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(new_lines) + "\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, keyfile)
    except Exception:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
        raise


def status_label(env_var: str, vals: dict[str, str]) -> str:
    val = vals.get(env_var, "")
    if env_var == "OLLAMA_ENABLED":
        return "ENABLED" if val in ("1", "true", "yes", "on") else "DISABLED"
    return "CONFIGURED" if not is_placeholder(val) else "NOT SET"


def print_status(keyfile: Path) -> None:
    vals = read_env_map(keyfile)
    print("\nSTRIX Hybrid CTF V1 — Provider Key Status (keys are never printed)")
    print(f"Key file: {keyfile} (mode {oct(keyfile.stat().st_mode & 0o777)})\n")
    print(f"  {'#':>2}  {'Provider':<14} {'Status':<11} {'Note'}")
    print("  " + "-" * 72)
    for idx, (slug, env_var, _label, note) in enumerate(PROVIDERS, 1):
        st = status_label(env_var, vals)
        mark = f"[{st}]"
        print(f"  {idx:>2}  {slug:<14} {mark:<13} {note}")
    print()


def reload_services(home: Path) -> None:
    stop_sh = home / "stop_strix_ctf.sh"
    start_sh = home / "start_strix_ctf.sh"
    if not (stop_sh.is_file() and start_sh.is_file()):
        return
    print("[INFO] Reloading STRIX Hybrid CTF services so the router picks up changes...")
    subprocess.run(["bash", str(stop_sh)], check=False)
    subprocess.run(["bash", str(start_sh)], check=False)


def find_provider(name: str) -> tuple[str, str, str, str] | None:
    q = name.strip().lower().replace("-", "_")
    aliases = {"google": "gemini", "nvidia": "nvidia_nim", "nim": "nvidia_nim", "hf": "huggingface", "custom": "custom_openai"}
    q = aliases.get(q, q)
    for entry in PROVIDERS:
        if entry[0] == q:
            return entry
    return None


def cmd_set(home: Path, keyfile: Path, prov_name: str, value: str) -> None:
    entry = find_provider(prov_name)
    if entry is None:
        valid = ", ".join(p[0] for p in PROVIDERS)
        raise SystemExit(f"[ERROR] Unknown provider '{prov_name}'. Valid: {valid}")
    slug, env_var, label, _ = entry
    if slug == "ollama":
        enabled = "1" if value.strip().lower() in ("1", "on", "true", "yes", "enable", "enabled") else "0"
        update_env_keys(keyfile, {"OLLAMA_ENABLED": enabled})
        print(f"[OK] {label} set to {'ENABLED' if enabled == '1' else 'DISABLED'} (mode 0600).")
    else:
        clean = value.strip()
        if not clean:
            raise SystemExit("[ERROR] Empty key value rejected.")
        update_env_keys(keyfile, {env_var: clean})
        print(f"[OK] {label} key saved to {keyfile} (mode 0600; value hidden).")
    reload_services(home)


def cmd_clear(home: Path, keyfile: Path, prov_name: str) -> None:
    entry = find_provider(prov_name)
    if entry is None:
        raise SystemExit(f"[ERROR] Unknown provider '{prov_name}'.")
    slug, env_var, label, _ = entry
    if slug == "custom_openai":
        update_env_keys(keyfile, {
            "CUSTOM_OPENAI_BASE_URL": PLACEHOLDERS["CUSTOM_OPENAI_BASE_URL"],
            "CUSTOM_OPENAI_API_KEY": PLACEHOLDERS["CUSTOM_OPENAI_API_KEY"],
            "CUSTOM_OPENAI_MODEL": PLACEHOLDERS["CUSTOM_OPENAI_MODEL"],
        })
    else:
        update_env_keys(keyfile, {env_var: PLACEHOLDERS[env_var]})
    print(f"[OK] {label} reset to placeholder (mode 0600).")
    reload_services(home)


def cmd_interactive(home: Path, keyfile: Path) -> None:
    changed = False
    while True:
        print_status(keyfile)
        print("Type a number (1-14) to configure, 'c <num>' to clear, or 'q' to finish:")
        try:
            choice = input("sctf-keys> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if choice.lower() in ("q", "quit", "exit", ""):
            break
        if choice.lower().startswith("c "):
            num_s = choice[2:].strip()
            if num_s.isdigit() and 1 <= int(num_s) <= len(PROVIDERS):
                slug, env_var, label, _ = PROVIDERS[int(num_s) - 1]
                update_env_keys(keyfile, {env_var: PLACEHOLDERS[env_var]})
                print(f"[OK] {label} reset to placeholder.")
                changed = True
            else:
                print("[ERROR] Invalid provider number.")
            continue
        if not choice.isdigit() or not (1 <= int(choice) <= len(PROVIDERS)):
            print("[ERROR] Enter a number from 1 to 14, or 'q' to finish.")
            continue
        slug, env_var, label, _ = PROVIDERS[int(choice) - 1]
        if slug == "ollama":
            ans = input("Enable local Ollama (http://127.0.0.1:11434/v1)? [y/N]: ").strip().lower()
            update_env_keys(keyfile, {"OLLAMA_ENABLED": "1" if ans in ("y", "yes", "1", "on") else "0"})
            print(f"[OK] Local Ollama {'ENABLED' if ans in ('y', 'yes', '1', 'on') else 'DISABLED'}.")
            changed = True
        elif slug == "custom_openai":
            base = input("Custom OpenAI-compatible Base URL (e.g. http://127.0.0.1:8000/v1): ").strip()
            model = input("Model ID: ").strip()
            key = getpass.getpass("Paste API key (hidden, press Enter): ").strip()
            updates: dict[str, str] = {}
            if base:
                updates["CUSTOM_OPENAI_BASE_URL"] = base
            if model:
                updates["CUSTOM_OPENAI_MODEL"] = model
            if key:
                updates["CUSTOM_OPENAI_API_KEY"] = key
            if updates:
                update_env_keys(keyfile, updates)
                print("[OK] Custom OpenAI-compatible provider saved (mode 0600).")
                changed = True
        else:
            key = getpass.getpass(f"Paste {label} API key (hidden, press Enter to cancel): ").strip()
            if key:
                update_env_keys(keyfile, {env_var: key})
                print(f"[OK] {label} key saved to {keyfile} (mode 0600; value hidden).")
                changed = True
            else:
                print("[INFO] Cancelled — unchanged.")
    if changed:
        reload_services(home)
    else:
        print("[INFO] No changes made.")


def main(argv: list[str]) -> int:
    home = resolve_home()
    keyfile = ensure_keyfile(home)
    if not argv:
        cmd_interactive(home, keyfile)
        return 0
    sub = argv[0].lower()
    if sub in ("status", "list", "ls"):
        print_status(keyfile)
        return 0
    if sub == "set" and len(argv) >= 3:
        cmd_set(home, keyfile, argv[1], argv[2])
        return 0
    if sub == "clear" and len(argv) >= 2:
        cmd_clear(home, keyfile, argv[1])
        return 0
    print(
        "Usage:\n"
        "  sctf keys                       Interactive menu (recommended, hides input)\n"
        "  sctf keys status                Show configured vs unset providers (never prints keys)\n"
        "  sctf keys set <provider> <val>  Save a key (or: sctf keys set ollama on)\n"
        "  sctf keys clear <provider>      Reset a provider back to its placeholder\n"
    )
    return 0 if sub in ("-h", "--help", "help") else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
