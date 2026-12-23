#!/usr/bin/env python3
"""
Strix Desktop Auto-Archiver & Live Sync (~/.strix/desktop_sync.py)

Automatically creates ~/Desktop/Strix-Reports/<domain>/ for every new (or resumed)
Strix scan and continuously mirrors ALL Strix findings, threat models, recon notes,
TODOs, SARIF, CSV, JSON, logs, coverage, and raw state into that domain folder
(both at top-level for instant access AND under runs/<timestamp>_<run_id>/ so
multiple scans of the same domain never overwrite history).
"""

from __future__ import annotations

import argparse
import datetime
import fcntl
import hashlib
import html
import json
import os
import re
import shutil
import signal
import sys
import time
import urllib.parse
from pathlib import Path

DESKTOP_BASE = Path.home() / "Desktop" / "Strix-Reports"

REPORT_CATEGORY_WEB = "Web-Testing"
REPORT_CATEGORY_CTF = "CTF-Findings"
REPORT_CATEGORY_MOBILE = "Mobile-iOS-Testing"
REPORT_CATEGORY_DIRS = (
    REPORT_CATEGORY_WEB,
    REPORT_CATEGORY_CTF,
    REPORT_CATEGORY_MOBILE,
)

_MOBILE_EXTENSIONS = (
    ".apk", ".aab", ".xapk", ".apks", ".ipa", ".dex", ".smali", ".mobileprovision",
)
_MOBILE_MARKERS = (
    "androidmanifest.xml", "info.plist", "podfile", "pubspec.yaml",
    "build.gradle", "build.gradle.kts", "gradlew", "xcode", ".xcodeproj", ".xcworkspace",
)
_MOBILE_KEYWORDS_RE = re.compile(
    r"(?:^|[^a-z0-9])(mobile|android|ios|apk|ipa|aab|frida|objection|masvs|mastg|mobsf|jadx|apktool|app[_-]?testing|flutter|react[_-]?native|swift|iphone|ipad)(?:[^a-z0-9]|$)",
    re.I,
)
_CTF_KEYWORDS_RE = re.compile(
    r"(?:(?:^|[^a-z0-9])(ctf|playctf|picoctf|hackthebox|htb|tryhackme|overthewire|natas\d*|pwnable|pwn\.college|ctfd|wargame|root-me|vulnhub|cyberdefenders|cryptohack|capture.?the.?flag|flag\{)(?:[^a-z0-9]|$)|(?:^|[^a-z0-9])challenges\.)",
    re.I,
)


def ensure_report_category_folders(base_dir: Path = DESKTOP_BASE) -> dict[str, Path]:
    """Ensure the 3 canonical category folders exist inside ~/Desktop/Strix-Reports/."""
    out: dict[str, Path] = {}
    for cat in REPORT_CATEGORY_DIRS:
        p = base_dir / cat
        p.mkdir(parents=True, exist_ok=True)
        out[cat] = p
    return out


def _path_has_mobile_artifacts(path_str: str) -> bool:
    raw = str(path_str or "").strip()
    if raw.startswith("file://"):
        raw = raw[7:]
    if not raw:
        return False
    low = raw.lower()
    if any(low.endswith(ext) for ext in _MOBILE_EXTENSIONS):
        return True
    p = Path(raw).expanduser()
    if not p.exists():
        return False
    if p.is_file():
        nm = p.name.lower()
        return any(nm.endswith(ext) for ext in _MOBILE_EXTENSIONS) or nm in _MOBILE_MARKERS
    # Bounded fast scan (depth <= 2, max 120 entries) to detect APK/IPA/Android/iOS projects
    try:
        checked = 0
        for child in p.iterdir():
            checked += 1
            if checked > 120:
                break
            nm = child.name.lower()
            if any(nm.endswith(ext) for ext in _MOBILE_EXTENSIONS) or nm in _MOBILE_MARKERS or nm.endswith((".xcodeproj", ".xcworkspace")):
                return True
            if child.is_dir() and nm in ("payload", "app", "android", "ios", "apk", "ipa", "extracted", "decompiled", "smali"):
                return True
            if child.is_dir():
                for sub in child.iterdir():
                    checked += 1
                    if checked > 120:
                        break
                    snm = sub.name.lower()
                    if any(snm.endswith(ext) for ext in _MOBILE_EXTENSIONS) or snm in _MOBILE_MARKERS:
                        return True
    except Exception:
        pass
    return False


def classify_report_category(
    targets: list[str] | None = None,
    *,
    prompt: str = "",
    domain: str = "",
    run_dir: Path | None = None,
    profile: str = "",
    explicit_category: str = "",
) -> str:
    """Classify a STRIX assessment into Web-Testing, CTF-Findings, or Mobile-iOS-Testing."""
    override = (explicit_category or os.environ.get("STRIX_REPORT_CATEGORY", "")).strip().lower()
    if override:
        if any(k in override for k in ("ctf", "flag", "challenge")):
            return REPORT_CATEGORY_CTF
        if any(k in override for k in ("mobile", "ios", "android", "apk", "ipa")):
            return REPORT_CATEGORY_MOBILE
        if any(k in override for k in ("web", "api", "bounty", "network")):
            return REPORT_CATEGORY_WEB

    t_list = [str(t or "").strip() for t in (targets or []) if str(t or "").strip()]
    if run_dir is not None and run_dir.is_dir():
        rj = run_dir / "run.json"
        if rj.is_file():
            try:
                with rj.open("r", encoding="utf-8", errors="ignore") as fh:
                    head = fh.read(4096)
                for m in re.finditer(r'"(?:original|target_path|target_url)"\s*:\s*"([^"\\]{2,260})"', head):
                    val = m.group(1).strip()
                    if val and val not in t_list:
                        t_list.append(val)
            except Exception:
                pass
        # Explicit CTF state markers inside run_dir
        try:
            if any((run_dir / mk).exists() for mk in ("ctf_state.json", "ctf_flags.json", ".state/ctf_state.json")):
                return REPORT_CATEGORY_CTF
        except Exception:
            pass

    prof_low = str(profile or "").strip().lower()
    blob_pre = " ".join([domain or "", prompt or "", prof_low, *t_list]).lower()
    explicit_mobile_signal = (
        any(_path_has_mobile_artifacts(t) for t in t_list)
        or bool(_MOBILE_KEYWORDS_RE.search(blob_pre))
        or any(tok in blob_pre for tok in ("--app", "--ios", "apktool", "smali", "--mobile"))
    )
    if explicit_mobile_signal and "ctf" not in prof_low and not _CTF_KEYWORDS_RE.search(blob_pre):
        return REPORT_CATEGORY_MOBILE
    if "ctf" in prof_low or os.environ.get("STRIX_CTF_MODE", "0") == "1":
        if not explicit_mobile_signal:
            return REPORT_CATEGORY_CTF

    # 1. Concrete mobile/iOS artifact detection on disk (highest signal for local mobile targets)
    if any(_path_has_mobile_artifacts(t) for t in t_list):
        return REPORT_CATEGORY_MOBILE

    blob = " ".join([domain or "", prompt or "", prof_low, *t_list])
    if _CTF_KEYWORDS_RE.search(blob):
        return REPORT_CATEGORY_CTF
    if _MOBILE_KEYWORDS_RE.search(blob):
        return REPORT_CATEGORY_MOBILE
    return REPORT_CATEGORY_WEB


_IOS_EXTENSIONS = (".ipa", ".mobileprovision")
_IOS_MARKERS = ("info.plist", "podfile", ".xcodeproj", ".xcworkspace", "payload")
_IOS_KEYWORDS_RE = re.compile(
    r"(?:^|[^a-z0-9])(ios|ipa|iphone|ipad|swift|xcode|cocoapods|info\.plist|testflight|swiftui|objective-c)(?:[^a-z0-9]|$)",
    re.I,
)
_REPORT_TYPE_SUFFIX_RE = re.compile(r"--(?:web|app|ios|ctf)$", re.I)


def _path_has_ios_artifacts(path_str: str) -> bool:
    raw = str(path_str or "").strip()
    if raw.startswith("file://"):
        raw = raw[7:]
    if not raw:
        return False
    low = raw.lower()
    if any(low.endswith(ext) for ext in _IOS_EXTENSIONS) or low.endswith((".xcodeproj", ".xcworkspace")):
        return True
    p = Path(raw).expanduser()
    if not p.exists():
        return False
    if p.is_file():
        nm = p.name.lower()
        return any(nm.endswith(ext) for ext in _IOS_EXTENSIONS) or nm in _IOS_MARKERS
    try:
        checked = 0
        for child in p.iterdir():
            checked += 1
            if checked > 120:
                break
            nm = child.name.lower()
            if any(nm.endswith(ext) for ext in _IOS_EXTENSIONS) or nm in _IOS_MARKERS or nm.endswith((".xcodeproj", ".xcworkspace")):
                return True
            if child.is_dir():
                for sub in child.iterdir():
                    checked += 1
                    if checked > 120:
                        break
                    snm = sub.name.lower()
                    if any(snm.endswith(ext) for ext in _IOS_EXTENSIONS) or snm in ("info.plist", "podfile"):
                        return True
    except Exception:
        pass
    return False


def classify_report_type(
    targets: list[str] | None = None,
    *,
    prompt: str = "",
    domain: str = "",
    run_dir: Path | None = None,
    profile: str = "",
    explicit_category: str = "",
) -> tuple[str, str]:
    """Return `(category_folder, report_type_tag)` where tag is one of `web | app | ios | ctf`."""
    override = (explicit_category or os.environ.get("STRIX_REPORT_CATEGORY", "")).strip().lower()
    if override == "ios" or "ios" in override and "mobile" not in override:
        return REPORT_CATEGORY_MOBILE, "ios"
    cat = classify_report_category(
        targets,
        prompt=prompt,
        domain=domain,
        run_dir=run_dir,
        profile=profile,
        explicit_category=explicit_category,
    )
    if cat == REPORT_CATEGORY_CTF:
        return cat, "ctf"
    if cat == REPORT_CATEGORY_MOBILE:
        t_list = [str(t or "").strip() for t in (targets or []) if str(t or "").strip()]
        blob = " ".join([domain or "", prompt or "", profile or "", *t_list])
        has_android = any(
            str(t).lower().endswith((".apk", ".aab", ".xapk", ".dex"))
            for t in t_list
        )
        if not has_android and (any(_path_has_ios_artifacts(t) for t in t_list) or _IOS_KEYWORDS_RE.search(blob)):
            return cat, "ios"
        return cat, "app"
    return REPORT_CATEGORY_WEB, "web"


def format_report_folder_name(site_name: str, report_type: str) -> str:
    """Format canonical report folder name as `<testing_site_name>--<web|app|ios|ctf>` (idempotent)."""
    raw = str(site_name or "").strip()
    base = _REPORT_TYPE_SUFFIX_RE.sub("", raw).strip("._-") or "strix-target"
    tag = str(report_type or "web").strip().lower()
    if tag not in ("web", "app", "ios", "ctf"):
        tag = "web"
    return f"{base}--{tag}"


def format_combined_pdf_filename(site_name: str, report_type: str = "web", *, ext: str = "pdf") -> str:
    """Format canonical combined findings report filename as `<targetname>-<web|app|ios|ctf>.pdf`."""
    raw = str(site_name or "").strip()
    base = _REPORT_TYPE_SUFFIX_RE.sub("", raw)
    base = re.sub(r"-(?:web|app|ios|ctf)$", "", base, flags=re.I)
    base = re.sub(r"[^A-Za-z0-9._-]+", "_", base).strip("._-") or "strix-target"
    tag = str(report_type or "web").strip().lower()
    if tag not in ("web", "app", "ios", "ctf"):
        tag = "web"
    return f"{base}-{tag}.{ext.lstrip('.')}"


def infer_combined_pdf_filename(dest_dir: Path, domain: str = "", run_dir: Path | None = None, *, ext: str = "pdf") -> str:
    """Derive `<targetname>-<type>.pdf` cleanly from dest_dir/domain/run_dir."""
    name_hint = dest_dir.name if dest_dir.name not in ("runs", "vulnerabilities", "reports") else (domain or dest_dir.parent.name)
    m_suf = _REPORT_TYPE_SUFFIX_RE.search(name_hint)
    if m_suf:
        rtype = m_suf.group(0)[2:].lower()
        return format_combined_pdf_filename(name_hint, rtype, ext=ext)
    # Check parent if dest_dir is `runs/<stamp>_<slug>`
    if dest_dir.parent.name == "runs":
        m_par = _REPORT_TYPE_SUFFIX_RE.search(dest_dir.parent.parent.name)
        if m_par:
            return format_combined_pdf_filename(dest_dir.parent.parent.name, m_par.group(0)[2:].lower(), ext=ext)
    cat_hint = dest_dir.parent.name if dest_dir.parent.name in REPORT_CATEGORY_DIRS else ""
    _, rtype = classify_report_type([domain or name_hint], domain=domain or name_hint, run_dir=run_dir, explicit_category=cat_hint)
    return format_combined_pdf_filename(domain or name_hint, rtype, ext=ext)


def resolve_report_dir(
    domain: str,
    targets: list[str] | None = None,
    *,
    prompt: str = "",
    run_dir: Path | None = None,
    profile: str = "",
    explicit_category: str = "",
    base_dir: Path = DESKTOP_BASE,
) -> Path:
    """Resolve ~/Desktop/Strix-Reports/<Category>/<site_name>--<web|app|ios|ctf> and ensure category dirs exist."""
    ensure_report_category_folders(base_dir)
    cat, rtype = classify_report_type(
        targets,
        prompt=prompt,
        domain=domain,
        run_dir=run_dir,
        profile=profile,
        explicit_category=explicit_category,
    )
    formatted = format_report_folder_name(domain, rtype)
    return base_dir / cat / formatted


def find_existing_desktop_domain_dir(domain: str, base_dir: Path = DESKTOP_BASE) -> Path | None:
    """Locate an existing domain report folder across the 3 category folders (formatted or legacy)."""
    clean = str(domain or "").strip()
    if not clean:
        return None
    base_clean = _REPORT_TYPE_SUFFIX_RE.sub("", clean)
    for cat in REPORT_CATEGORY_DIRS:
        for nm in (clean, f"{base_clean}--web", f"{base_clean}--app", f"{base_clean}--ios", f"{base_clean}--ctf", base_clean):
            cand = base_dir / cat / nm
            if cand.is_dir():
                return cand
    legacy = base_dir / clean
    if legacy.is_dir():
        return legacy
    return None


def _resolve_ctf_home_safe() -> str:
    """Resolve active STRIX CTF home strictly without ever referencing Enterprise ~/.strix."""
    try:
        from strix_paths import get_strix_home
        return str(get_strix_home())
    except Exception:
        for var in ("STRIX_CTF_HOME", "STRIX_HOME"):
            val = os.environ.get(var, "").strip()
            if val and "/.strix" not in val and not val.rstrip("/").endswith(".strix"):
                return os.path.expanduser(val)
        return str(Path(__file__).resolve().parent)


def _redact_sync_text(raw: Any) -> str:
    txt = str(raw if raw is not None else "")
    if not txt:
        return txt
    try:
        _home_s = _resolve_ctf_home_safe()
        if _home_s not in sys.path:
            sys.path.insert(0, _home_s)
        from enterprise.safety import redact_sensitive
        txt = redact_sensitive(txt)
    except Exception:
        pass
    try:
        from nexus.burp_ai_passive_intel import HttpPrivacyRedactor, PrivacyMode
        txt = HttpPrivacyRedactor.apply(txt, PrivacyMode.BALANCED)["redacted_text"]
    except Exception:
        pass
    return txt


def sanitize_folder_name(name: str) -> str:
    s = name.strip().lower()
    s = re.sub(r"[^a-z0-9._-]+", "_", s)
    s = s.strip("._-")
    return s[:96] or "strix-target"


def extract_domain_folder(targets: list[str]) -> str:
    """Derive a clean domain-based folder name from target URLs, domains, IPs, or paths."""
    cleaned = [t.strip() for t in targets if t and t.strip()]
    if not cleaned:
        return "unknown-target"

    # Prefer URL / domain / IP target over local path if multiple targets were given
    chosen = cleaned[0]
    for t in cleaned:
        if re.match(r"^https?://", t, re.I) or (not Path(t).expanduser().exists() and "." in t and "/" not in t):
            chosen = t
            break

    low = chosen.lower()

    # Git SSH URL: git@github.com:org/repo.git
    m_git = re.match(r"^git@([^:]+):(.+?)(?:\.git)?$", chosen)
    if m_git:
        host = m_git.group(1)
        repo = m_git.group(2).replace("/", "_")
        return sanitize_folder_name(f"{host}_{repo}")

    # HTTP(S) URL
    if re.match(r"^https?://", low):
        parsed = urllib.parse.urlparse(chosen)
        host = (parsed.hostname or "").strip().lower()
        if host in ("github.com", "gitlab.com", "bitbucket.org") and parsed.path.strip("/"):
            repo = parsed.path.strip("/").removesuffix(".git").replace("/", "_")
            return sanitize_folder_name(f"{host}_{repo}")
        if host:
            return sanitize_folder_name(host)

    # Postman URI
    if low.startswith("postman://"):
        return sanitize_folder_name("postman_" + chosen[len("postman://"):].split("?")[0])

    # Local path (supports file:// URI, single APK/IPA file, or directory containing an APK/IPA)
    local_raw = chosen[7:] if low.startswith("file://") else chosen
    p = Path(local_raw).expanduser()
    if low.startswith("file://") or p.exists() or local_raw.startswith(("/", "./", "../", "~")):
        rp = p.resolve() if p.exists() else p
        _generic_dirs = {"app_testing", "app-testing", "apps", "mobile", "apk", "apks", "ipa", "ipas", "downloads", "test", "testing", "target", "workspace"}
        if rp.is_file() and rp.suffix.lower() in (".apk", ".aab", ".xapk", ".ipa"):
            return sanitize_folder_name(rp.stem or "mobile-app")
        if rp.is_dir() and rp.name.lower() in _generic_dirs:
            try:
                app_files = sorted(
                    f for f in rp.iterdir()
                    if f.is_file() and f.suffix.lower() in (".apk", ".aab", ".xapk", ".ipa")
                )
                if len(app_files) == 1:
                    return sanitize_folder_name(app_files[0].stem)
            except Exception:
                pass
        name = rp.stem if (rp.is_file() and rp.suffix.lower() in (".apk", ".aab", ".xapk", ".ipa")) else rp.name
        return sanitize_folder_name(name or "local-target")

    # Bare domain or IP (optionally with port or path)
    host_only = chosen.split("/", 1)[0].split(":", 1)[0]
    return sanitize_folder_name(host_only)


def extract_domain_from_run_json(run_dir: Path) -> str | None:
    rj = run_dir / "run.json"
    if not rj.is_file():
        return None
    try:
        data = json.loads(rj.read_text(encoding="utf-8", errors="ignore"))
        targets = []
        for ti in data.get("targets_info", []) or []:
            orig = ti.get("original") or ti.get("details", {}).get("target_url")
            if orig:
                targets.append(str(orig))
        if targets:
            return extract_domain_folder(targets)
    except Exception:
        pass
    return None


def copy_if_changed(src: Path, dst: Path) -> bool:
    if not src.is_file():
        return False
    try:
        st = src.stat()
        if dst.is_file():
            dst_st = dst.stat()
            if dst_st.st_size == st.st_size and int(dst_st.st_mtime) >= int(st.st_mtime):
                return False
        dst.parent.mkdir(parents=True, exist_ok=True)
        tmp = dst.with_name(dst.name + ".sync.tmp")
        shutil.copy2(src, tmp)
        os.replace(tmp, dst)
        return True
    except OSError:
        return False


def render_threat_models_md(state_dir: Path, out_path: Path) -> int:
    tm_file = state_dir / "threat_models.json"
    if not tm_file.is_file():
        return 0
    try:
        data = json.loads(tm_file.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return 0
    if not isinstance(data, dict) or not data:
        return 0

    parts = ["# Security Threat Models\n"]
    count = 0
    for key, entry in data.items():
        if not isinstance(entry, dict):
            continue
        count += 1
        target = entry.get("target") or key
        written_at = entry.get("written_at") or ""
        written_by = entry.get("written_by") or "Assessment Engine"
        content = (entry.get("content") or "").strip()
        parts.append(
            f"---\n\n"
            f"> **Target:** `{target}`  \n"
            f"> **Written By:** {written_by}  \n"
            f"> **Updated At:** {written_at}\n\n"
            f"{content}\n"
        )
    if count > 0:
        out_path.write_text("\n".join(parts), encoding="utf-8")
    return count


def render_notes_md(state_dir: Path, out_path: Path) -> int:
    notes_file = state_dir / "notes.json"
    if not notes_file.is_file():
        return 0
    try:
        data = json.loads(notes_file.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return 0
    if not isinstance(data, dict) or not data:
        return 0

    items = [v for v in data.values() if isinstance(v, dict)]
    items.sort(key=lambda x: str(x.get("created_at") or ""))

    lines = [f"# Reconnaissance & Assessment Notes ({len(items)} total)\n"]
    for idx, n in enumerate(items, 1):
        title = n.get("title") or f"Note {idx}"
        cat = n.get("category") or "general"
        tags = ", ".join(str(t) for t in (n.get("tags") or []))
        agent = n.get("agent_name") or "Agent"
        ts = n.get("updated_at") or n.get("created_at") or ""
        body = (n.get("content") or "").strip()
        lines.append(f"## {idx}. {title}")
        meta = f"**Category:** `{cat}` | **Agent:** {agent}"
        if tags:
            meta += f" | **Tags:** `{tags}`"
        if ts:
            meta += f" | **Time:** `{ts}`"
        lines.append(meta + "\n")
        lines.append(body + "\n")

    out_path.write_text("\n".join(lines), encoding="utf-8")
    return len(items)


def render_todos_md(state_dir: Path, out_path: Path) -> int:
    todos_file = state_dir / "todos.json"
    if not todos_file.is_file():
        return 0
    try:
        data = json.loads(todos_file.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return 0
    if not isinstance(data, dict) or not data:
        return 0

    lines = ["# Assessment Tasks & Coverage Checklist\n"]
    total = 0
    for agent_id, tasks in data.items():
        if not isinstance(tasks, dict):
            continue
        lines.append(f"## Agent `{agent_id}`\n")
        for tid, t in tasks.items():
            if not isinstance(t, dict):
                continue
            total += 1
            status = str(t.get("status") or "pending").lower()
            box = "x" if status in ("completed", "done") else " "
            prio = str(t.get("priority") or "medium").upper()
            title = t.get("title") or tid
            desc = (t.get("description") or "").strip()
            lines.append(f"- [{box}] **[{prio}]** {title} _({status})_")
            if desc:
                lines.append(f"  - {desc}")
        lines.append("")

    if total > 0:
        out_path.write_text("\n".join(lines), encoding="utf-8")
    return total


def render_summary_md(
    domain: str,
    run_dir: Path,
    dest_dir: Path,
    tm_count: int,
    notes_count: int,
    todos_count: int,
    archive_rel: str,
) -> None:
    run_meta = {}
    rj = run_dir / "run.json"
    if rj.is_file():
        try:
            run_meta = json.loads(rj.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            pass

    vulns = []
    vj = run_dir / "vulnerabilities.json"
    if vj.is_file():
        try:
            raw_v = json.loads(vj.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(raw_v, list):
                vulns = raw_v
            elif isinstance(raw_v, dict):
                vulns = raw_v.get("vulnerabilities") or raw_v.get("findings") or []
        except Exception:
            pass

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for v in vulns:
        if not isinstance(v, dict):
            continue
        sev = str(v.get("severity") or "info").lower()
        if sev in sev_counts:
            sev_counts[sev] += 1
        elif sev.startswith("info"):
            sev_counts["info"] += 1

    vuln_md_files = sorted((dest_dir / "vulnerabilities").glob("*.md")) if (dest_dir / "vulnerabilities").is_dir() else []
    targets = [
        ti.get("original") or ti.get("details", {}).get("target_url") or ""
        for ti in (run_meta.get("targets_info") or [])
    ]
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    lines = [
        f"# Security Vulnerability Assessment & Findings — `{domain}`",
        "",
        f"- **Target(s):** {', '.join(f'`{t}`' for t in targets if t) or f'`{domain}`'}",
        f"- **Latest Run ID:** `{run_meta.get('run_name') or run_dir.name}`",
        f"- **Status:** `{run_meta.get('status') or 'running'}`",
        f"- **Started:** `{run_meta.get('start_time') or ''}`",
        f"- **Ended:** `{run_meta.get('end_time') or 'in progress'}`",
        f"- **Last Synced to Desktop:** `{now_str}`",
        f"- **Run Snapshot:** `{archive_rel}`",
        f"- **Source Assessment Directory:** `{run_dir}`",
        "",
        "## Findings Overview",
        "",
        f"| Critical | High | Medium | Low | Info | Total Reports |",
        f"| :---: | :---: | :---: | :---: | :---: | :---: |",
        f"| **{sev_counts['critical']}** | **{sev_counts['high']}** | **{sev_counts['medium']}** | **{sev_counts['low']}** | **{sev_counts['info']}** | **{max(len(vulns), len(vuln_md_files))}** |",
        "",
    ]

    if vulns:
        lines.append("### Discovered Vulnerability Candidates & Reports\n")
        lines.append("| # | Severity | CVSS | Verification State | Title | File |")
        lines.append("| :--- | :--- | :---: | :--- | :--- | :--- |")
        for idx, v in enumerate(vulns, 1):
            if not isinstance(v, dict):
                continue
            vid = v.get("id") or f"vuln-{idx:04d}"
            sev = str(v.get("severity") or "").upper()
            cvss = v.get("cvss_v31_score") or v.get("cvss") or v.get("cvss_score") or ""
            vstate = str(v.get("validation_status") or v.get("classification") or v.get("verification_state") or "Awaiting AG-12 Review")
            title = _redact_sync_text(str(v.get("title") or vid)).replace("|", "\\|")
            fpath = f"vulnerabilities/{vid}.md"
            lines.append(f"| {idx} | **{sev}** | {cvss} | `{vstate}` | {title} | `{fpath}` |")
        lines.append("")
    elif vuln_md_files:
        lines.append("### Vulnerability Reports\n")
        for vf in vuln_md_files:
            lines.append(f"- `vulnerabilities/{vf.name}`")
        lines.append("")

    lines.extend([
        "## Included Artifacts",
        "",
        f"- `{infer_combined_pdf_filename(dest_dir, domain, run_dir)}` — All individual finding reports combined into one print-ready PDF preserving full CLI commands, scripts, HTTP traffic & confirmation proof ({len(vuln_md_files)} finding(s))",
        f"- `ENTERPRISE_DASHBOARD.html` — Interactive offline Executive Security Dashboard (Posture Grade `A+`–`F`, 4-Tier filters, expandable PoCs, Purple-Team ATT&CK/Blue-Team detection, Compliance tags, SLA roadmap & run-over-run delta)",
        f"- `VULNERABILITIES_REPORT.xlsx` — Enterprise 5-Sheet Excel Workbook (`Executive Summary`, `Tier 1 - Confirmed`, `Tier 2-4 & FP Log`, `Purple Team & Compliance`, `Remediation SLA Plan`)",
        f"- `COMPLIANCE_AND_RISK_MATRIX.md` — Weighted Security Posture Grade + OWASP Top 10 / API Top 10 / ASVS v5 / SOC 2 / ISO 27001 / PCI-DSS v4.0 Traceability",
        f"- `PURPLE_TEAM_DEFENSE_AND_DETECTION.md` — Purple-Team Red+Blue Playbook (MITRE ATT&CK mapping, SIEM/Sigma detection logic, WAF virtual patches & CI/CD regression assertions)",
        f"- `ENTERPRISE_ASSESSMENT_SUMMARY.md` — Enterprise 4-Tier Executive Summary (`CONFIRMED` / `POSSIBLE` / `MAYBE` / `INFORMATIONAL`) & SLA Remediation Roadmap",
        f"- `penetration_test_report.md` — Full executive & technical vulnerability report",
        f"- `THREAT_MODEL.md` — Rendered threat model ({tm_count} model(s))",
        f"- `NOTES.md` — Reconnaissance, endpoints & specialist notes ({notes_count} note(s))",
        f"- `TODOS.md` — Assessment tasks & coverage checklist ({todos_count} task(s))",
        f"- `vulnerabilities/` — Individual vulnerability PoCs, executed CLI commands, responses & verification reports ({len(vuln_md_files)} file(s))",
        f"- `vulnerabilities.json` & `vulnerabilities.csv` — Machine-readable findings",
        f"- `findings.sarif` — SARIF v2.1 security report",
        f"- `coverage.json`, `run.json`, `strix.log` — Telemetry, coverage & complete run logs",
        f"- `raw_state/` — Complete raw `.state/` assessment database & JSON files",
        "",
    ])

    (dest_dir / "README_SUMMARY.md").write_text("\n".join(lines), encoding="utf-8")


def _fmt_tok_compact(n: int) -> str:
    if n >= 1_000_000:
        return f"{n / 1_000_000:.2f}M"
    if n >= 1_000:
        return f"{n / 1_000:.1f}K"
    return str(n)


def _load_json_safe(path: Path, default):
    if not path.is_file():
        return default
    try:
        return json.loads(path.read_text(encoding="utf-8", errors="ignore"))
    except Exception:
        return default


def _assess_fp_qa_badge(v: dict) -> tuple[str, bool]:
    """Return (QA badge string, is_spa_or_fp_warning) for a filed vulnerability report."""
    blob = " ".join(
        str(v.get(k) or "")
        for k in ("title", "description", "technical_analysis", "evidence", "poc_description")
    ).lower()
    has_poc = bool(str(v.get("poc_script_code") or "").strip())
    has_counter = bool(str(v.get("counterevidence") or "").strip())
    independently_verified = any(
        m in blob for m in ("valid, authentic & independently verified", "live verified: valid & authentic", "independently re-verified live")
    )
    spa_soft200 = (
        ("200 ok" in blob or "http 200" in blob)
        and any(m in blob for m in ("text/html", "<!doctype html", "index.html", "react ui rendering", "client-side only", "react component rendering"))
        and not any(m in blob for m in ("application/json", "strix-canary-404", "confirmed backend mutation", "canary differential"))
    )
    if spa_soft200:
        return "⚠️ Review (Possible SPA Soft-200)", True
    if independently_verified and has_poc:
        return "✅ VALID & AUTHENTIC (Independent Live Repro)", False
    if has_poc and has_counter:
        return "✅ Verified + PoC + Counterevidence", False
    if has_poc:
        return "✅ Verified + PoC", False
    return "ℹ️ Verified (Add PoC Script)", False


def _snippet(text: str, limit: int = 180) -> str:
    clean = re.sub(r"\s+", " ", (text or "").strip()).replace("|", "\\|")
    return (clean[: limit - 1] + "…") if len(clean) > limit else clean


def render_enterprise_summary_md(
    domain: str,
    run_dir: Path,
    dest_dir: Path,
    tm_count: int,
    notes_count: int,
    todos_count: int,
    archive_rel: str,
) -> None:
    """Generate an audit-ready Enterprise 4-Tier Security Assessment Summary."""
    run_meta = _load_json_safe(run_dir / "run.json", {})
    if not isinstance(run_meta, dict):
        run_meta = {}

    raw_v = _load_json_safe(run_dir / "vulnerabilities.json", [])
    if isinstance(raw_v, list):
        vulns = [v for v in raw_v if isinstance(v, dict)]
    elif isinstance(raw_v, dict):
        vulns = [v for v in (raw_v.get("vulnerabilities") or raw_v.get("findings") or []) if isinstance(v, dict)]
    else:
        vulns = []

    state_dir = run_dir / ".state"
    notes_raw = _load_json_safe(state_dir / "notes.json", {})
    notes = [n for n in notes_raw.values() if isinstance(n, dict)] if isinstance(notes_raw, dict) else []
    notes.sort(key=lambda x: str(x.get("created_at") or ""))

    todos_raw = _load_json_safe(state_dir / "todos.json", {})
    todo_stats = {"total": 0, "done": 0, "skipped": 0, "pending": 0, "in_progress": 0}
    agent_ids: set[str] = set()
    if isinstance(todos_raw, dict):
        for aid, tasks in todos_raw.items():
            if not isinstance(tasks, dict):
                continue
            agent_ids.add(str(aid))
            for t in tasks.values():
                if not isinstance(t, dict):
                    continue
                todo_stats["total"] += 1
                st = str(t.get("status") or "pending").lower()
                if st in ("completed", "done"):
                    todo_stats["done"] += 1
                elif st == "skipped":
                    todo_stats["skipped"] += 1
                elif st == "in_progress":
                    todo_stats["in_progress"] += 1
                else:
                    todo_stats["pending"] += 1

    cov_raw = _load_json_safe(run_dir / "coverage.json", {})
    cov_entries = len(cov_raw.get("entries") or []) if isinstance(cov_raw, dict) else 0
    cov_gaps = len(cov_raw.get("gaps") or []) if isinstance(cov_raw, dict) else 0

    # Token & request telemetry from run.json
    llm = run_meta.get("llm_usage") if isinstance(run_meta.get("llm_usage"), dict) else {}
    in_tok = int(llm.get("input_tokens") or 0)
    out_tok = int(llm.get("output_tokens") or 0)
    tot_tok = int(llm.get("total_tokens") or (in_tok + out_tok))
    reqs = int(llm.get("requests") or 0)
    for ag in (llm.get("agents") or []):
        if isinstance(ag, dict) and ag.get("agent_id"):
            agent_ids.add(str(ag["agent_id"]))

    # Classify vulnerabilities into Tier 1 (Confirmed), Tier 2 (Possible/SPA-Review), Tier 4 (Info)
    sev_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4, "informational": 4}
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

    tier1_confirmed: list[tuple[dict, str]] = []
    tier2_possible: list[dict] = []
    tier3_maybe: list[dict] = []
    tier4_info: list[dict] = []
    fp_eliminated: list[dict] = []

    # Resolve enterprise project AG-12 verification decisions so unsealed findings NEVER enter Tier 1 Confirmed
    _ag12_decisions: dict[str, dict] = {}
    _ag12_store = None
    _ag12_pid = str(os.environ.get("STRIX_ACTIVE_PROJECT_ID") or run_meta.get("project_id") or "").strip()
    _ag12_rid = str(os.environ.get("STRIX_ACTIVE_RUN_ID") or run_meta.get("enterprise_run_id") or "").strip()
    try:
        import sys as _ds_sys
        _home_s = _resolve_ctf_home_safe()
        if _home_s not in _ds_sys.path:
            _ds_sys.path.insert(0, _home_s)
        from enterprise.state import AssessmentStateStore as _DsStore
        from nexus.finding_accuracy import enforce_confirmed_promotion_gate as _ds_gate
        from nexus.live_finding_lifecycle import _match_decision as _ds_match, load_verification_decisions as _ds_load_dec
        _ep_root = Path(os.environ.get("STRIX_PROJECTS_ROOT") or os.path.join(_home_s, "ctf_projects"))
        _cand_pdir: Path | None = None
        if _ag12_pid and (_ep_root / _ag12_pid).is_dir():
            _cand_pdir = _ep_root / _ag12_pid
        elif not _ag12_pid and domain and _ep_root.is_dir() and domain not in ("127.0.0.1", "localhost"):
            _dom_low = domain.strip().lower().split(":", 1)[0]
            for _pd in _ep_root.iterdir():
                for _meta_fn in ("project.json", "scope_manifest.json"):
                    _pj = _pd / _meta_fn
                    if _pj.is_file():
                        try:
                            _pjd = json.loads(_pj.read_text(encoding="utf-8", errors="ignore"))
                            if _dom_low and _dom_low == str(_pjd.get("primary_domain") or "").strip().lower().split(":", 1)[0]:
                                _cand_pdir = _pd
                                _ag12_pid = str(_pjd.get("project_id") or _pd.name)
                                break
                        except Exception:
                            pass
                if _cand_pdir is not None:
                    break
        if _cand_pdir is not None and (_cand_pdir / "state.db").is_file():
            _ag12_store = _DsStore(_cand_pdir, read_only=True)
            _ag12_decisions = _ds_load_dec(_cand_pdir, _ag12_rid)
    except Exception:
        _ds_gate = None  # type: ignore
        _ds_match = None  # type: ignore

    for v in sorted(vulns, key=lambda x: (sev_order.get(str(x.get("severity") or "info").lower(), 9), str(x.get("id") or ""))):
        sev = str(v.get("severity") or "info").lower()
        sev_key = "info" if sev.startswith("info") else (sev if sev in sev_counts else "info")
        sev_counts[sev_key] += 1
        badge, fp_warn = _assess_fp_qa_badge(v)
        desc_up = str(v.get("description") or "").upper()
        conf = str(v.get("confidence") or "").lower()

        _ag12_allowed = False
        if _ag12_store is not None and _ds_gate is not None:
            try:
                _gres = _ds_gate(v, store=_ag12_store, project_id=_ag12_pid, run_id=_ag12_rid, historical_record=False)
                _ag12_allowed = bool(_gres.get("allowed_confirmed"))
            except Exception:
                _ag12_allowed = False
        elif _ag12_decisions and _ds_match is not None and _ds_gate is not None:
            # Decisions file without open store: run full promotion gate against matched record
            # rather than trusting 64-hex string length alone.
            _d = _ds_match(v, _ag12_decisions)
            if _d and _d.get("status") == "CONFIRMED":
                try:
                    _gres_d = _ds_gate(v, verification_record=_d, project_id=_ag12_pid, run_id=_ag12_rid, historical_record=False)
                    _ag12_allowed = bool(_gres_d.get("allowed_confirmed"))
                except Exception:
                    _ag12_allowed = False
        # Master Remediation DEF-01: Removed standalone blind 64-char length bypass.
        # Without a verified store-backed AG-12 gate decision, fail closed (Tier 2).

        if "VERDICT: POSSIBLE" in desc_up or fp_warn or conf == "low":
            tier2_possible.append({
                "source": f"Report `{v.get('id') or 'vuln'}`",
                "title": str(v.get("title") or v.get("id") or "Untitled"),
                "surface": str(v.get("endpoint") or v.get("target") or domain),
                "detail": f"{badge} — " + _snippet(str(v.get("description") or v.get("impact") or ""), 150),
                "ref": f"vulnerabilities/{v.get('id')}.md" if v.get("id") else "NOTES.md",
            })
        elif sev_key == "info":
            tier4_info.append({
                "source": f"Report `{v.get('id') or 'info'}`",
                "title": str(v.get("title") or v.get("id") or "Informational"),
                "surface": str(v.get("endpoint") or v.get("target") or domain),
                "detail": _snippet(str(v.get("description") or ""), 160),
                "ref": f"vulnerabilities/{v.get('id')}.md" if v.get("id") else "NOTES.md",
            })
        elif not _ag12_allowed:
            tier2_possible.append({
                "source": f"Report `{v.get('id') or 'vuln'}` (Awaiting AG-12 Seal)",
                "title": str(v.get("title") or v.get("id") or "Untitled"),
                "surface": str(v.get("endpoint") or v.get("target") or domain),
                "detail": "[AWAITING AG-12 INDEPENDENT VERIFICATION] — " + _snippet(str(v.get("description") or v.get("impact") or ""), 140),
                "ref": f"vulnerabilities/{v.get('id')}.md" if v.get("id") else "NOTES.md",
            })
        else:
            tier1_confirmed.append((v, badge))

    # Classify structured notes into Tier 2 (POSSIBLE), Tier 3 (MAYBE), Tier 4 (INFO), and FP Eliminated
    for n in notes:
        title = str(n.get("title") or "Note").strip()
        title_up = title.upper()
        cat = str(n.get("category") or "").lower()
        content = str(n.get("content") or "")
        content_up = content[:600].upper()
        agent = str(n.get("agent_name") or "Agent")

        if (
            "[FALSE POSITIVE ELIMINATED]" in title_up
            or "FALSE POSITIVE ELIMINATED" in content_up
            or "[EXHAUSTED" in title_up
            or "EXHAUSTED — NOT REPRODUCED" in content_up
        ):
            fp_eliminated.append({
                "title": title,
                "agent": agent,
                "detail": _snippet(content, 170),
            })
        elif "[TIER 2" in title_up or "VERDICT: POSSIBLE" in content_up or cat == "finding_tier2":
            tier2_possible.append({
                "source": f"Note ({agent})",
                "title": title,
                "surface": domain,
                "detail": _snippet(content, 170),
                "ref": "NOTES.md",
            })
        elif (
            "[TIER 3" in title_up
            or "VERDICT: MAYBE" in content_up
            or "VERDICT: UNCONFIRMED" in content_up
            or "UNCONFIRMED / NEEDS CLARIFICATION" in title_up
            or cat == "finding_tier3"
        ):
            tier3_maybe.append({
                "source": f"Note ({agent})",
                "title": title,
                "detail": _snippet(content, 180),
                "ref": "NOTES.md",
            })
        elif "[TIER 4" in title_up or "VERDICT: INFO" in content_up or cat in ("finding_tier4", "recon", "hardening", "info"):
            tier4_info.append({
                "source": f"Note ({agent})",
                "title": title,
                "surface": domain,
                "detail": _snippet(content, 160),
                "ref": "NOTES.md",
            })

    targets = [
        ti.get("original") or ti.get("details", {}).get("target_url") or ""
        for ti in (run_meta.get("targets_info") or [])
        if isinstance(ti, dict)
    ]
    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Determine overall risk rating strictly from Tier 1 Confirmed findings
    t1_sevs = [str(v.get("severity") or "info").lower() for v, _ in tier1_confirmed]
    if "critical" in t1_sevs:
        overall_risk = "CRITICAL"
    elif "high" in t1_sevs:
        overall_risk = "HIGH"
    elif "medium" in t1_sevs:
        overall_risk = "MEDIUM"
    elif "low" in t1_sevs:
        overall_risk = "LOW"
    elif tier2_possible:
        overall_risk = "ELEVATED (Pending Tier 2 Verification)"
    else:
        overall_risk = "LOW / INFORMATIONAL"

    lines = [
        f"# Enterprise Security Assessment Summary — `{domain}`",
        "",
        f"> **Overall Risk Posture:** **`{overall_risk}`**  ",
        f"> **Target(s):** {', '.join(f'`{t}`' for t in targets if t) or f'`{domain}`'}  ",
        f"> **Run ID:** `{run_meta.get('run_name') or run_dir.name}` | **Status:** `{run_meta.get('status') or 'running'}`  ",
        f"> **Window:** `{run_meta.get('start_time') or 'N/A'}` → `{run_meta.get('end_time') or 'in progress'}`  ",
        f"> **Synced:** `{now_str}` | **Snapshot:** `{archive_rel}`",
        "",
        "---",
        "",
        "## 1. Executive Scorecard & Telemetry",
        "",
        "| Assessment Metric | Value |",
        "| :--- | :--- |",
        f"| **Tier 1 — Confirmed Vulnerabilities** | **{len(tier1_confirmed)}** (`Critical: {sum(1 for s in t1_sevs if s == 'critical')}`, `High: {sum(1 for s in t1_sevs if s == 'high')}`, `Medium: {sum(1 for s in t1_sevs if s == 'medium')}`, `Low: {sum(1 for s in t1_sevs if s == 'low')}`) |",
        f"| **Tier 2 — Possible Findings (Partial Proof / QA Flagged)** | **{len(tier2_possible)}** |",
        f"| **Tier 3 — Maybe / Needs Manual Review** | **{len(tier3_maybe)}** |",
        f"| **Tier 4 — Informational & Hardening** | **{len(tier4_info)}** |",
        f"| **Eliminated False Positives Logged** | **{len(fp_eliminated)}** |",
        f"| **Assessment Progress (TODOs)** | `{todo_stats['done']}` done / `{todo_stats['skipped']}` skipped / `{todo_stats['pending'] + todo_stats['in_progress']}` open (Total: `{max(todo_stats['total'], todos_count)}`) |",
        f"| **Coverage & Threat Modeling** | `{tm_count}` Threat Model(s), `{cov_entries}` Coverage Entries (`{cov_gaps}` gaps), `{notes_count}` Technical Notes, `{len(agent_ids)}` Agent(s) |",
        f"| **AI Audit Telemetry (Exact)** | `{reqs}` requests · `{_fmt_tok_compact(in_tok)}` in / `{_fmt_tok_compact(out_tok)}` out (`{_fmt_tok_compact(tot_tok)}` total tokens) |",
        "",
        "---",
        "",
        "## 2. TIER 1 — Confirmed Vulnerabilities (`VERDICT: YES — CONFIRMED LIVE`)",
        "",
    ]

    if tier1_confirmed:
        lines.append("| # | Severity | CVSS | Endpoint / Surface | Title | Anti-FP QA | Report |")
        lines.append("| :---: | :---: | :---: | :--- | :--- | :--- | :--- |")
        for idx, (v, badge) in enumerate(tier1_confirmed, 1):
            vid = str(v.get("id") or f"vuln-{idx:04d}")
            sev = str(v.get("severity") or "").upper()
            cvss = v.get("cvss") or v.get("cvss_score") or "—"
            ep = _snippet(str(v.get("method") or "") + " " + str(v.get("endpoint") or v.get("target") or domain), 48)
            title = _snippet(str(v.get("title") or vid), 70)
            lines.append(f"| {idx} | **{sev}** | `{cvss}` | `{ep}` | {title} | {badge} | `vulnerabilities/{vid}.md` |")
        lines.append("")
    else:
        lines.append("_No Tier 1 Confirmed vulnerabilities are currently filed for this run._\n")

    lines.extend([
        "---",
        "",
        "## 3. TIER 2 — Possible Findings (`VERDICT: POSSIBLE — PARTIAL PROOF`)",
        "_Live security-relevant anomalies or QA-flagged items requiring secondary confirmation before escalation._",
        "",
    ])
    if tier2_possible:
        lines.append("| # | Source | Title | Observed Signal / QA Note | Artifact |")
        lines.append("| :---: | :--- | :--- | :--- | :--- |")
        for idx, item in enumerate(tier2_possible, 1):
            lines.append(f"| {idx} | {item['source']} | {_snippet(item['title'], 65)} | {item['detail']} | `{item['ref']}` |")
        lines.append("")
    else:
        lines.append("_No Tier 2 Possible findings recorded._\n")

    lines.extend([
        "---",
        "",
        "## 4. TIER 3 — Maybe / Needs Manual Review (`VERDICT: MAYBE — UNCONFIRMED`)",
        "_Blocked, credential-gated, or theoretical hypotheses isolated cleanly from confirmed risk._",
        "",
    ])
    if tier3_maybe:
        lines.append("| # | Source | Hypothesis / Surface | Details & Blocker | Artifact |")
        lines.append("| :---: | :--- | :--- | :--- | :--- |")
        for idx, item in enumerate(tier3_maybe, 1):
            lines.append(f"| {idx} | {item['source']} | {_snippet(item['title'], 65)} | {item['detail']} | `{item['ref']}` |")
        lines.append("")
    else:
        lines.append("_No Tier 3 Maybe / Manual Review items recorded._\n")

    lines.extend([
        "---",
        "",
        "## 5. TIER 4 — Informational & Hardening (`VERDICT: INFO`)",
        "",
    ])
    if tier4_info:
        lines.append("| # | Source | Title | Summary | Artifact |")
        lines.append("| :---: | :--- | :--- | :--- | :--- |")
        for idx, item in enumerate(tier4_info[:30], 1):
            lines.append(f"| {idx} | {item['source']} | {_snippet(item['title'], 65)} | {item['detail']} | `{item['ref']}` |")
        if len(tier4_info) > 30:
            lines.append(f"\n_...and {len(tier4_info) - 30} additional informational entries in `NOTES.md`._")
        lines.append("")
    else:
        lines.append("_No Tier 4 Informational entries recorded yet — see `NOTES.md` for full reconnaissance output._\n")

    if fp_eliminated:
        lines.extend([
            "---",
            "",
            "## 6. Eliminated False Positives Log",
            "",
            "| # | Agent | Candidate Dismissed | Counterevidence Summary |",
            "| :---: | :--- | :--- | :--- |",
        ])
        for idx, item in enumerate(fp_eliminated, 1):
            lines.append(f"| {idx} | {item['agent']} | {_snippet(item['title'], 65)} | {item['detail']} |")
        lines.append("")

    # Build SLA Remediation Roadmap automatically from findings
    p0 = [v for v, _ in tier1_confirmed if str(v.get("severity") or "").lower() in ("critical", "high")]
    p1 = [v for v, _ in tier1_confirmed if str(v.get("severity") or "").lower() == "medium"]
    p2 = [v for v, _ in tier1_confirmed if str(v.get("severity") or "").lower() == "low"]

    lines.extend([
        "---",
        "",
        "## 7. Enterprise Remediation SLA Roadmap",
        "",
        f"### P0 — Immediate Remediation (24–72 Hours) · `{len(p0)}` item(s)",
    ])
    if p0:
        for v in p0:
            lines.append(f"- **[{str(v.get('severity') or '').upper()}]** `{v.get('id')}` — {v.get('title')} (`vulnerabilities/{v.get('id')}.md`)")
    else:
        lines.append("- None confirmed.")

    lines.append(f"\n### P1 — Short-Term Remediation (7–14 Days) · `{len(p1)}` item(s)")
    if p1:
        for v in p1:
            lines.append(f"- **[MEDIUM]** `{v.get('id')}` — {v.get('title')} (`vulnerabilities/{v.get('id')}.md`)")
    else:
        lines.append("- None confirmed.")

    lines.append(f"\n### P2 — Medium-Term Hardening & Tier 2 Verification (30 Days) · `{len(p2) + len(tier2_possible)}` item(s)")
    if p2 or tier2_possible:
        for v in p2:
            lines.append(f"- **[LOW]** `{v.get('id')}` — {v.get('title')} (`vulnerabilities/{v.get('id')}.md`)")
        for item in tier2_possible[:10]:
            lines.append(f"- **[TIER 2 VERIFY]** {item['title']} (`{item['ref']}`)")
    else:
        lines.append("- None pending.")

    lines.extend([
        "\n### P3 — Strategic Defense-in-Depth (60–90 Days)",
        "- Resolve Tier 4 informational/header/TLS/DNS hardening items (`NOTES.md` & `penetration_test_report.md`).",
        "- Add automated CI/CD regression tests for every remediated Tier 1 vulnerability and enforce strict server-side authorization.",
        "- Maintain continuous subdomain, sourcemap, and API perimeter monitoring across the full domain.",
        "",
    ])

    # Compute run-over-run differential against the most recent prior snapshot in runs/ (if any)
    delta = _compute_run_delta(dest_dir, archive_rel, [v for v, _ in tier1_confirmed])
    delta_md: list[str] = []
    if delta["prev_run"]:
        delta_md = [
            "",
            "---",
            "",
            f"## 8. Multi-Run Differential vs Previous Scan (`{delta['prev_run']}`)",
            "",
            f"- **New Findings (`+NEW`):** `{len(delta['new'])}`",
            f"- **Remediated / Resolved (`FIXED`):** `{len(delta['fixed'])}`",
            f"- **Persistent Findings (`PERSISTENT`):** `{len(delta['persistent'])}`",
            "",
        ]
        if delta["new"]:
            delta_md.append("### Newly Introduced / Discovered")
            for t in delta["new"][:20]:
                delta_md.append(f"- `[NEW]` {t}")
        if delta["fixed"]:
            delta_md.append("\n### Resolved Since Previous Scan")
            for t in delta["fixed"][:20]:
                delta_md.append(f"- `[FIXED]` {t}")
    (dest_dir / "ENTERPRISE_ASSESSMENT_SUMMARY.md").write_text(
        _redact_sync_text("\n".join(lines + delta_md) + "\n"), encoding="utf-8"
    )

    _render_purple_team_defense_md(
        dest_dir=dest_dir,
        domain=domain,
        now_str=now_str,
        tier1_confirmed=tier1_confirmed,
        cov_entries=cov_entries,
        cov_gaps=cov_gaps,
        todo_stats=todo_stats,
        todos_count=todos_count,
    )

    score, grade = _compute_posture_grade(tier1_confirmed, tier2_possible)
    _render_compliance_matrix_md(
        dest_dir=dest_dir,
        domain=domain,
        now_str=now_str,
        score=score,
        grade=grade,
        overall_risk=overall_risk,
        tier1_confirmed=tier1_confirmed,
    )

    _render_vulnerabilities_xlsx(
        dest_dir=dest_dir,
        domain=domain,
        overall_risk=overall_risk,
        score=score,
        grade=grade,
        targets=targets,
        run_meta=run_meta,
        run_dir=run_dir,
        now_str=now_str,
        tier1_confirmed=tier1_confirmed,
        tier2_possible=tier2_possible,
        tier3_maybe=tier3_maybe,
        tier4_info=tier4_info,
        fp_eliminated=fp_eliminated,
        todo_stats=todo_stats,
        todos_count=todos_count,
        tm_count=tm_count,
        cov_entries=cov_entries,
        cov_gaps=cov_gaps,
        notes_count=notes_count,
        agent_count=len(agent_ids),
        reqs=reqs,
        in_tok=in_tok,
        out_tok=out_tok,
        tot_tok=tot_tok,
        p0=p0,
        p1=p1,
        p2=p2,
    )

    _render_enterprise_dashboard_html(
        dest_dir=dest_dir,
        domain=domain,
        overall_risk=overall_risk,
        targets=targets,
        run_meta=run_meta,
        run_dir=run_dir,
        now_str=now_str,
        tier1_confirmed=tier1_confirmed,
        tier2_possible=tier2_possible,
        tier3_maybe=tier3_maybe,
        tier4_info=tier4_info,
        fp_eliminated=fp_eliminated,
        todo_stats=todo_stats,
        todos_count=todos_count,
        tm_count=tm_count,
        cov_entries=cov_entries,
        cov_gaps=cov_gaps,
        notes_count=notes_count,
        agent_count=len(agent_ids),
        reqs=reqs,
        in_tok=in_tok,
        out_tok=out_tok,
        tot_tok=tot_tok,
        p0=p0,
        p1=p1,
        p2=p2,
        delta=delta,
    )


def _map_purple_team_defense(v: dict) -> dict:
    """Map a verified finding to MITRE ATT&CK, Blue-Team SIEM detection, WAF virtual patch, and CI/CD regression test."""
    blob = " ".join(
        str(v.get(k) or "") for k in ("title", "finding_class", "cwe", "description", "endpoint")
    ).lower()
    ep = str(v.get("endpoint") or v.get("target") or "/")
    method = str(v.get("method") or "HTTP").upper()

    if any(k in blob for k in ("sql", "sqli", "nosql")):
        return {
            "tactic": "Initial Access / Collection",
            "technique": "T1190 — Exploit Public-Facing Application (Injection)",
            "siem": f"Alert on `{method} {ep}` when query/body contains SQL/NoSQL operators (`UNION`, `SLEEP`, `OR 1=1`, `$ne`, `$gt`) OR sudden 500 error spikes followed by oversized 200 JSON responses.",
            "waf": f"Enable strict managed SQLi/NoSQLi inspection rules on `{ep}` and enforce strict regex/type schema validation at the API gateway.",
            "regression": f"Automated test asserting parameterized queries reject injection syntax on `{ep}` without SQL errors or extra rows.",
        }
    if any(k in blob for k in ("jwt", "oauth", "auth bypass", "session", "mfa", "otp", "token", "password")):
        return {
            "tactic": "Defense Evasion / Credential Access",
            "technique": "T1550.001 / T1078 — Alternate Auth Material & Valid Accounts",
            "siem": f"Alert on JWT signature/algorithm anomalies (`alg=none`, HS/RS mismatch), token reuse after logout/password-reset, or high-velocity auth failures on `{ep}`.",
            "waf": f"Enforce strict JWT algorithm allowlist (`RS256`/`ES256`), key pinning, and tight IP/account rate limits on `{ep}` at the API gateway.",
            "regression": f"CI/CD auth test verifying forged/unsigned/expired/revoked tokens receive `401 Unauthorized` on `{ep}`.",
        }
    if any(k in blob for k in ("idor", "bola", "bfla", "authorization", "privilege", "tenant", "mass assignment", "access control")):
        return {
            "tactic": "Privilege Escalation / Collection",
            "technique": "T1078 / T1213 — Access Control Bypass & Data Repository Access",
            "siem": f"Log `actor_user_id`, `actor_org_id`, and `target_resource_owner_id` on `{ep}`; trigger high-priority SIEM alert whenever `actor != owner` without explicit admin role OR sequential ID enumeration occurs.",
            "waf": f"Enforce strict route-level RBAC/scope verification at the gateway for `{ep}` and add burst-rate limits on parameterized resource IDs.",
            "regression": f"Dual-account (`User A` vs `User B`) integration test asserting cross-user/non-admin requests to `{ep}` return `403 Forbidden`.",
        }
    if any(k in blob for k in ("xss", "cross-site scripting", "dom", "html injection")):
        return {
            "tactic": "Execution / Initial Access",
            "technique": "T1059.007 — Command and Scripting Interpreter: JavaScript",
            "siem": f"Alert on WAF/CSP violation reports (`report-to`/`report-uri`) and script-tag/event-handler payloads targeting `{ep}`.",
            "waf": f"Deploy strict CSP (`script-src 'nonce-...'`, no `'unsafe-inline'`), `HttpOnly` session cookies, and WAF XSS filtering on `{ep}`.",
            "regression": f"Browser/unit test asserting HTML/JS metacharacters submitted to `{ep}` are strictly context-encoded and never execute.",
        }
    if any(k in blob for k in ("ssrf", "metadata", "open redirect")):
        return {
            "tactic": "Discovery / Credential Access",
            "technique": "T1552.005 — Cloud Instance Metadata API / Internal Pivot",
            "siem": f"Alert on outbound app-tier requests to RFC1918, `169.254.169.254`, `127.0.0.1`, or unexpected external domains initiated via `{ep}`.",
            "waf": f"Enforce IMDSv2 hop-limit=1, egress DNS/IP allowlisting, and URL scheme/host validation on `{ep}`.",
            "regression": f"Unit test asserting loopback, link-local, and internal CIDR URLs passed to `{ep}` are rejected before any socket connect.",
        }
    if any(k in blob for k in ("coupon", "basket", "checkout", "price", "billing", "race", "toctou", "business logic", "workflow")):
        return {
            "tactic": "Impact / Defense Evasion",
            "technique": "T1565 — Data Manipulation (Business Logic / State Abuse)",
            "siem": f"Alert on concurrent identical state-changing requests (`{method} {ep}` within <500ms), duplicate coupon/promo IDs per user/order, or negative/zero pricing anomalies.",
            "waf": f"Enforce idempotency keys, per-user concurrency throttling on `{ep}`, and reject expired/duplicate promo codes server-side.",
            "regression": f"Concurrency & state-machine test asserting parallel/replayed calls to `{ep}` succeed at most once and enforce valid prices/expiration.",
        }
    if any(k in blob for k in ("sourcemap", ".js.map", "secret", "credential", "api key", ".env", ".git", "exposure", "disclosure")):
        return {
            "tactic": "Reconnaissance / Credential Access",
            "technique": "T1552 / T1592 — Unsecured Credentials & Host Information",
            "siem": f"Alert on external access attempts to `*.map`, `/.git/*`, `/.env`, or backup artifacts and audit secret usage telemetry immediately.",
            "waf": f"Block public access to `*.js.map`, `/.git*`, `/.env*`, and debug endpoints at CDN/reverse proxy; rotate any exposed private credentials.",
            "regression": f"CI/CD build & deploy check verifying sourcemaps are never uploaded to public web roots and `gitleaks` passes with zero leaks.",
        }
    return {
        "tactic": "Initial Access / Defense Evasion",
        "technique": "T1190 — Exploit Public-Facing Application",
        "siem": f"Monitor structured application & gateway logs for anomalous error rates, unexpected HTTP methods, and malformed payloads on `{ep}`.",
        "waf": f"Apply strict request schema validation, rate limiting, and least-privilege routing rules for `{ep}`.",
        "regression": f"Add an automated negative security test in CI/CD verifying `{ep}` enforces secure expected behavior.",
    }


def _render_purple_team_defense_md(
    *,
    dest_dir: Path,
    domain: str,
    now_str: str,
    tier1_confirmed: list[tuple[dict, str]],
    cov_entries: int,
    cov_gaps: int,
    todo_stats: dict,
    todos_count: int,
) -> None:
    """Generate a Purple-Team (Red + Blue) MITRE ATT&CK, SIEM Detection & WAF Virtual Patching Blueprint."""
    open_todos = todo_stats["pending"] + todo_stats["in_progress"]
    tot_todos = max(todo_stats["total"], todos_count)
    gap_status = "ZERO GAPS" if (cov_gaps == 0 and open_todos == 0 and tot_todos > 0) else f"{cov_gaps} coverage gap(s), {open_todos} open TODO(s)"

    lines = [
        f"# Purple-Team (Red + Blue) Defense & Detection Blueprint — `{domain}`",
        "",
        f"> **Generated:** `{now_str}`  ",
        f"> **Confirmed Tier 1 Findings Mapped:** `{len(tier1_confirmed)}`  ",
        f"> **Zero-Gap Verification Status:** `{gap_status}` (`{cov_entries}` coverage entries, `{todo_stats['done']}/{tot_todos}` TODOs done)",
        "",
        "---",
        "",
        "## 1. MITRE ATT&CK Mapping Matrix (Red-Team Findings → Blue-Team Controls)",
        "",
    ]

    if tier1_confirmed:
        lines.append("| Finding ID | Severity | Endpoint | MITRE ATT&CK Tactic | MITRE ATT&CK Technique |")
        lines.append("| :--- | :---: | :--- | :--- | :--- |")
        mapped_items = []
        for idx, (v, _) in enumerate(tier1_confirmed, 1):
            vid = str(v.get("id") or f"vuln-{idx:04d}")
            sev = str(v.get("severity") or "").upper()
            ep = _snippet(str(v.get("method") or "") + " " + str(v.get("endpoint") or v.get("target") or domain), 48)
            pt = _map_purple_team_defense(v)
            mapped_items.append((vid, sev, str(v.get("title") or vid), ep, pt))
            lines.append(f"| `{vid}` | **{sev}** | `{ep}` | {pt['tactic']} | `{pt['technique']}` |")

        lines.extend(["", "---", "", "## 2. Blue-Team Detection Engineering, WAF Containment & CI/CD Guards", ""])
        for vid, sev, title, ep, pt in mapped_items:
            lines.extend([
                f"### `{vid}` [{sev}] — {title}",
                f"- **MITRE ATT&CK:** `{pt['technique']}` (*{pt['tactic']}*)",
                f"- **Affected Surface:** `{ep}`",
                f"- **SIEM / Sigma Detection Logic:** {pt['siem']}",
                f"- **Immediate WAF / Gateway Containment:** {pt['waf']}",
                f"- **CI/CD Automated Regression Guard:** {pt['regression']}",
                "",
            ])
    else:
        lines.append("_No Tier 1 Confirmed vulnerabilities to map yet — re-check once verification completes._\n")

    lines.extend([
        "---",
        "",
        "## 3. Baseline Blue-Team Telemetry & Hardening Checklist",
        "- [ ] Ensure structured JSON logging on API gateways and app servers captures `request_id`, `actor_user_id`, `actor_org_id`, `src_ip`, `method`, `path`, `status_code`, and `latency_ms`.",
        "- [ ] Emit explicit `401`/`403`/`404` JSON responses on `/api/*` routes (eliminating silent SPA `200 OK` HTML fallbacks that hide unauthorized probe telemetry).",
        "- [ ] Configure automated CSP `report-to` telemetry, `HttpOnly`/`Secure`/`SameSite` cookies, strict CORS allowlists, and `*.js.map` CDN blocking.",
        "- [ ] Run automated endpoint, mobile, and sourcemap coverage verification on every assessment to confirm 0 untested hosts, sourcemaps, or high-value endpoints.",
        "",
    ])

    (dest_dir / "PURPLE_TEAM_DEFENSE_AND_DETECTION.md").write_text("\n".join(lines), encoding="utf-8")


def _compute_posture_grade(tier1_confirmed: list[tuple[dict, str]], tier2_possible: list[dict]) -> tuple[int, str]:
    """Compute a transparent 0-100 Enterprise Security Posture Score & Letter Grade (A+ to F)."""
    penalty = 0
    for v, _ in tier1_confirmed:
        sev = str(v.get("severity") or "info").lower()
        penalty += {"critical": 28, "high": 16, "medium": 8, "low": 3}.get(sev, 0)
    penalty += min(10, len(tier2_possible) * 2)
    score = max(0, min(100, 100 - penalty))
    if score >= 97:
        grade = "A+"
    elif score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 65:
        grade = "C"
    elif score >= 45:
        grade = "D"
    else:
        grade = "F"
    return score, grade


def _map_compliance_controls(v: dict) -> dict:
    """Map a Tier 1 vulnerability to OWASP Top 10, API Top 10, ASVS v5, SOC 2, ISO 27001, and PCI-DSS v4.0."""
    blob = " ".join(str(v.get(k) or "") for k in ("title", "finding_class", "cwe", "description", "endpoint")).lower()
    if any(k in blob for k in ("idor", "bola", "bfla", "authorization", "privilege", "tenant", "mass assignment", "access control")):
        return {
            "owasp_web": "A01:2021 Broken Access Control",
            "owasp_api": "API1:2023 BOLA / API5:2023 BFLA",
            "asvs": "ASVS V4 (Access Control)",
            "soc2": "CC6.1 / CC6.3",
            "iso27001": "A.8.2 / A.8.3",
            "pci_dss": "Req 7.2 / Req 6.2.4",
        }
    if any(k in blob for k in ("jwt", "oauth", "auth", "session", "mfa", "otp", "token", "password")):
        return {
            "owasp_web": "A07:2021 Identification & Auth Failures",
            "owasp_api": "API2:2023 Broken Authentication",
            "asvs": "ASVS V2/V3 (Auth & Sessions)",
            "soc2": "CC6.1 / CC6.2",
            "iso27001": "A.8.5 / A.8.24",
            "pci_dss": "Req 8.3 / Req 6.2.4",
        }
    if any(k in blob for k in ("sql", "sqli", "nosql", "xss", "ssti", "xxe", "command", "injection")):
        return {
            "owasp_web": "A03:2021 Injection",
            "owasp_api": "API8:2023 Security Misconfiguration / Injection",
            "asvs": "ASVS V5 (Validation & Encoding)",
            "soc2": "CC6.6 / CC7.1",
            "iso27001": "A.8.26 / A.8.28",
            "pci_dss": "Req 6.2.4 / Req 6.4.1",
        }
    if any(k in blob for k in ("ssrf", "metadata", "redirect")):
        return {
            "owasp_web": "A10:2021 SSRF",
            "owasp_api": "API7:2023 SSRF",
            "asvs": "ASVS V12/V13 (Files & APIs)",
            "soc2": "CC6.6 / CC6.7",
            "iso27001": "A.8.20 / A.8.26",
            "pci_dss": "Req 1.3 / Req 6.2.4",
        }
    if any(k in blob for k in ("coupon", "basket", "checkout", "price", "billing", "race", "toctou", "business logic", "workflow")):
        return {
            "owasp_web": "A04:2021 Insecure Design",
            "owasp_api": "API6:2023 Sensitive Business Flows",
            "asvs": "ASVS V11 (Business Logic)",
            "soc2": "CC6.1 / PI1.3",
            "iso27001": "A.8.25 / A.8.28",
            "pci_dss": "Req 6.2.4 / Req 6.3",
        }
    if any(k in blob for k in ("sourcemap", ".js.map", "secret", "credential", "api key", ".env", ".git", "cors", "csp", "header")):
        return {
            "owasp_web": "A05:2021 Security Misconfiguration",
            "owasp_api": "API8:2023 Security Misconfiguration",
            "asvs": "ASVS V14 (Configuration)",
            "soc2": "CC6.6 / CC6.7",
            "iso27001": "A.8.9 / A.8.24",
            "pci_dss": "Req 2.2 / Req 6.4",
        }
    return {
        "owasp_web": "A05:2021 Security Misconfiguration",
        "owasp_api": "API8:2023 Security Misconfiguration",
        "asvs": "ASVS V1/V14",
        "soc2": "CC6.6 / CC7.2",
        "iso27001": "A.8.8 / A.8.28",
        "pci_dss": "Req 6.2.4",
    }


def _render_compliance_matrix_md(
    *,
    dest_dir: Path,
    domain: str,
    now_str: str,
    score: int,
    grade: str,
    overall_risk: str,
    tier1_confirmed: list[tuple[dict, str]],
) -> None:
    """Write Enterprise Compliance & Standards Traceability Matrix (OWASP, ASVS v5, SOC 2, ISO 27001, PCI-DSS v4.0)."""
    lines = [
        f"# Enterprise Compliance & Security Posture Matrix — `{domain}`",
        "",
        f"> **Security Posture Grade:** **`{grade}` (`{score}/100`)**  ",
        f"> **Overall Risk Posture:** **`{overall_risk}`**  ",
        f"> **Confirmed Tier 1 Findings Mapped:** `{len(tier1_confirmed)}` | **Generated:** `{now_str}`",
        "",
        "---",
        "",
        "## Standards & Compliance Traceability Matrix",
        "",
    ]
    if tier1_confirmed:
        lines.append("| ID | Severity | Title | OWASP Web | OWASP API | ASVS v5 | SOC 2 | ISO 27001:2022 | PCI-DSS v4.0 |")
        lines.append("| :--- | :---: | :--- | :--- | :--- | :--- | :---: | :---: | :---: |")
        for idx, (v, _) in enumerate(tier1_confirmed, 1):
            vid = str(v.get("id") or f"vuln-{idx:04d}")
            sev = str(v.get("severity") or "").upper()
            title = _snippet(str(v.get("title") or vid), 52)
            cm = _map_compliance_controls(v)
            lines.append(
                f"| `{vid}` | **{sev}** | {title} | {cm['owasp_web']} | {cm['owasp_api']} | {cm['asvs']} | `{cm['soc2']}` | `{cm['iso27001']}` | `{cm['pci_dss']}` |"
            )
    else:
        lines.append("_No Tier 1 Confirmed findings — full compliance baseline clean for tested scope._")

    lines.append("")
    (dest_dir / "COMPLIANCE_AND_RISK_MATRIX.md").write_text("\n".join(lines), encoding="utf-8")


def _xlsx_safe(val, max_len: int = 32000):
    """Sanitize cell text for Excel (strip illegal control chars + neutralize formula injection CWE-1236)."""
    if val is None:
        return ""
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return val
    s = str(val)
    # Strip illegal XML 1.0 control characters rejected by openpyxl
    s = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", s)
    if len(s) > max_len:
        s = s[: max_len - 16] + "\n...[truncated]"
    s_lstrip = s.lstrip()
    if s and (s[0] in ("=", "+", "-", "@", "\t", "\r") or (s_lstrip and s_lstrip[0] in ("=", "+", "-", "@", "\t", "\r"))):
        s = "'" + s
    return s


def _render_vulnerabilities_xlsx(
    *,
    dest_dir: Path,
    domain: str,
    overall_risk: str,
    score: int,
    grade: str,
    targets: list[str],
    run_meta: dict,
    run_dir: Path,
    now_str: str,
    tier1_confirmed: list[tuple[dict, str]],
    tier2_possible: list[dict],
    tier3_maybe: list[dict],
    tier4_info: list[dict],
    fp_eliminated: list[dict],
    todo_stats: dict,
    todos_count: int,
    tm_count: int,
    cov_entries: int,
    cov_gaps: int,
    notes_count: int,
    agent_count: int,
    reqs: int,
    in_tok: int,
    out_tok: int,
    tot_tok: int,
    p0: list[dict],
    p1: list[dict],
    p2: list[dict],
) -> None:
    """Generate a professionally styled 5-sheet Enterprise Excel (.xlsx) Vulnerability Register."""
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
        from openpyxl.utils import get_column_letter
    except Exception:
        return

    wb = Workbook()

    # Shared executive styles
    navy_fill = PatternFill("solid", fgColor="1E293B")
    sub_fill = PatternFill("solid", fgColor="334155")
    zebra_fill = PatternFill("solid", fgColor="F8FAFC")
    white_fill = PatternFill("solid", fgColor="FFFFFF")

    sev_fills = {
        "CRITICAL": PatternFill("solid", fgColor="FEE2E2"),
        "HIGH": PatternFill("solid", fgColor="FFEDD5"),
        "MEDIUM": PatternFill("solid", fgColor="FEF9C3"),
        "LOW": PatternFill("solid", fgColor="DCFCE7"),
        "INFO": PatternFill("solid", fgColor="E2E8F0"),
        "TIER 2 - POSSIBLE": PatternFill("solid", fgColor="FEF3C7"),
        "TIER 3 - MAYBE": PatternFill("solid", fgColor="EDE9FE"),
        "TIER 4 - INFO": PatternFill("solid", fgColor="E0F2FE"),
        "FP ELIMINATED": PatternFill("solid", fgColor="D1FAE5"),
    }
    sev_fonts = {
        "CRITICAL": Font(name="Calibri", size=10, bold=True, color="991B1B"),
        "HIGH": Font(name="Calibri", size=10, bold=True, color="9A3412"),
        "MEDIUM": Font(name="Calibri", size=10, bold=True, color="854D0E"),
        "LOW": Font(name="Calibri", size=10, bold=True, color="166534"),
        "INFO": Font(name="Calibri", size=10, bold=True, color="334155"),
        "TIER 2 - POSSIBLE": Font(name="Calibri", size=10, bold=True, color="92400E"),
        "TIER 3 - MAYBE": Font(name="Calibri", size=10, bold=True, color="5B21B6"),
        "TIER 4 - INFO": Font(name="Calibri", size=10, bold=True, color="075985"),
        "FP ELIMINATED": Font(name="Calibri", size=10, bold=True, color="065F46"),
    }

    hdr_font = Font(name="Calibri", size=10, bold=True, color="FFFFFF")
    title_font = Font(name="Calibri", size=14, bold=True, color="FFFFFF")
    body_font = Font(name="Calibri", size=10, color="0F172A")
    bold_font = Font(name="Calibri", size=10, bold=True, color="0F172A")
    thin_side = Side(style="thin", color="CBD5E1")
    border = Border(left=thin_side, right=thin_side, top=thin_side, bottom=thin_side)
    wrap_top = Alignment(vertical="top", wrap_text=True)
    center_mid = Alignment(horizontal="center", vertical="center", wrap_text=True)

    def _style_table(ws, headers: list[str], widths: list[int], start_row: int = 1) -> None:
        ws.freeze_panes = f"A{start_row + 1}"
        for col_i, h in enumerate(headers, 1):
            cell = ws.cell(row=start_row, column=col_i, value=h)
            cell.fill = navy_fill
            cell.font = hdr_font
            cell.alignment = center_mid
            cell.border = border
            ws.column_dimensions[get_column_letter(col_i)].width = widths[col_i - 1]
        ws.row_dimensions[start_row].height = 24

    # ---------------- Sheet 1: Executive Summary ----------------
    ws_sum = wb.active
    ws_sum.title = "Executive Summary"
    ws_sum.merge_cells("A1:D1")
    t_cell = ws_sum["A1"]
    t_cell.value = _xlsx_safe(f"Security Vulnerability Assessment & Findings — {domain}")
    t_cell.fill = navy_fill
    t_cell.font = title_font
    t_cell.alignment = Alignment(horizontal="left", vertical="center", indent=1)
    ws_sum.row_dimensions[1].height = 30

    t1_sevs = [str(v.get("severity") or "info").lower() for v, _ in tier1_confirmed]
    tot_todos = max(todo_stats["total"], todos_count)
    summary_rows = [
        ("Target(s)", ", ".join(t for t in targets if t) or domain),
        ("Run ID", str(run_meta.get("run_name") or run_dir.name)),
        ("Assessment Status", str(run_meta.get("status") or "running")),
        ("Security Posture Grade", f"{grade} ({score}/100)"),
        ("Overall Risk Posture", overall_risk),
        ("Last Synced", now_str),
        ("", ""),
        ("Tier 1 — Confirmed Vulnerabilities", len(tier1_confirmed)),
        ("  • Critical", sum(1 for s in t1_sevs if s == "critical")),
        ("  • High", sum(1 for s in t1_sevs if s == "high")),
        ("  • Medium", sum(1 for s in t1_sevs if s == "medium")),
        ("  • Low", sum(1 for s in t1_sevs if s == "low")),
        ("Tier 2 — Possible Findings (Partial Proof / QA)", len(tier2_possible)),
        ("Tier 3 — Maybe / Needs Manual Review", len(tier3_maybe)),
        ("Tier 4 — Informational & Hardening", len(tier4_info)),
        ("Eliminated / Exhausted False Positives", len(fp_eliminated)),
        ("", ""),
        ("TODO Progress", f"{todo_stats['done']} done / {todo_stats['skipped']} skipped / {todo_stats['pending'] + todo_stats['in_progress']} open (Total {tot_todos})"),
        ("Coverage & Threat Models", f"{tm_count} threat model(s), {cov_entries} coverage entries ({cov_gaps} gaps), {notes_count} notes, {agent_count} agent(s)"),
        ("AI Telemetry (Exact)", f"{reqs} requests · {_fmt_tok_compact(in_tok)} in / {_fmt_tok_compact(out_tok)} out ({_fmt_tok_compact(tot_tok)} total tokens)"),
    ]
    ws_sum.column_dimensions["A"].width = 40
    ws_sum.column_dimensions["B"].width = 62
    ws_sum.column_dimensions["C"].width = 18
    ws_sum.column_dimensions["D"].width = 18
    for idx, (k, val) in enumerate(summary_rows, 3):
        c1 = ws_sum.cell(row=idx, column=1, value=_xlsx_safe(k))
        c2 = ws_sum.cell(row=idx, column=2, value=_xlsx_safe(val))
        if k:
            c1.font = bold_font
            c2.font = body_font
            c1.fill = zebra_fill if idx % 2 == 0 else white_fill
            c2.fill = zebra_fill if idx % 2 == 0 else white_fill
            c1.border = border
            c2.border = border
            c1.alignment = wrap_top
            c2.alignment = wrap_top

    # ---------------- Sheet 2: Tier 1 - Confirmed ----------------
    ws_t1 = wb.create_sheet("Tier 1 - Confirmed")
    t1_headers = [
        "ID", "Severity", "CVSS", "SLA", "Title", "Method", "Endpoint / Surface",
        "CWE / Class", "Anti-FP & Live Verification QA", "MITRE ATT&CK",
        "OWASP Web", "OWASP API", "ASVS v5", "SOC 2", "ISO 27001", "PCI-DSS v4.0",
        "Description", "Impact", "Counterevidence", "Step-by-Step PoC",
        "PoC Script", "Remediation Steps", "Blue-Team SIEM Detection", "WAF Virtual Patch",
        "Report File", "Status",
    ]
    t1_widths = [13, 12, 8, 13, 40, 9, 34, 24, 34, 34, 28, 28, 22, 16, 16, 18, 52, 42, 40, 56, 52, 52, 46, 46, 26, 12]
    _style_table(ws_t1, t1_headers, t1_widths, 1)

    for r_idx, (v, badge) in enumerate(tier1_confirmed, 2):
        vid = str(v.get("id") or f"vuln-{r_idx - 1:04d}")
        sev = str(v.get("severity") or "info").upper()
        cvss = v.get("cvss") or v.get("cvss_score") or ""
        sla = "P0 (24-72h)" if sev in ("CRITICAL", "HIGH") else ("P1 (7-14d)" if sev == "MEDIUM" else "P2 (30d)")
        pt = _map_purple_team_defense(v)
        cm = _map_compliance_controls(v)
        cwe_cls = " / ".join(x for x in (str(v.get("cwe") or ""), str(v.get("finding_class") or "")) if x) or "—"
        vals = [
            vid, sev, cvss, sla, str(v.get("title") or vid),
            str(v.get("method") or "").upper() or "HTTP",
            str(v.get("endpoint") or v.get("target") or domain),
            cwe_cls, badge, pt["technique"],
            cm["owasp_web"], cm["owasp_api"], cm["asvs"], cm["soc2"], cm["iso27001"], cm["pci_dss"],
            _redact_sync_text(v.get("description") or ""),
            _redact_sync_text(v.get("impact") or ""),
            _redact_sync_text(v.get("counterevidence") or ""),
            _redact_sync_text(v.get("poc_description") or ""),
            _redact_sync_text(v.get("poc_script_code") or ""),
            _redact_sync_text(v.get("remediation") or v.get("remediation_steps") or ""),
            pt["siem"], pt["waf"],
            f"vulnerabilities/{vid}.md", "Open",
        ]
        fill = zebra_fill if r_idx % 2 == 0 else white_fill
        for c_idx, raw_val in enumerate(vals, 1):
            cell = ws_t1.cell(row=r_idx, column=c_idx, value=_xlsx_safe(raw_val))
            cell.border = border
            cell.alignment = center_mid if c_idx in (1, 2, 3, 4, 6, 26) else wrap_top
            if c_idx == 2 and sev in sev_fills:
                cell.fill = sev_fills[sev]
                cell.font = sev_fonts[sev]
            else:
                cell.fill = fill
                cell.font = bold_font if c_idx in (1, 5) else body_font
        ws_t1.row_dimensions[r_idx].height = 68
    ws_t1.auto_filter.ref = f"A1:{get_column_letter(len(t1_headers))}{max(2, len(tier1_confirmed) + 1)}"

    # ---------------- Sheet 3: Tier 2-4 & FP Log ----------------
    ws_t24 = wb.create_sheet("Tier 2-4 & FP Log")
    t24_headers = ["Tier", "Source", "Title", "Observed Signal / Details / Counterevidence", "Artifact Reference"]
    t24_widths = [20, 24, 42, 72, 28]
    _style_table(ws_t24, t24_headers, t24_widths, 1)

    extra_rows = []
    for item in tier2_possible:
        extra_rows.append(("TIER 2 - POSSIBLE", item["source"], item["title"], item["detail"], item["ref"]))
    for item in tier3_maybe:
        extra_rows.append(("TIER 3 - MAYBE", item["source"], item["title"], item["detail"], item["ref"]))
    for item in tier4_info:
        extra_rows.append(("TIER 4 - INFO", item["source"], item["title"], item["detail"], item["ref"]))
    for item in fp_eliminated:
        extra_rows.append(("FP ELIMINATED", item["agent"], item["title"], item["detail"], "NOTES.md"))

    for r_idx, row_vals in enumerate(extra_rows, 2):
        tier_lbl = row_vals[0]
        fill = zebra_fill if r_idx % 2 == 0 else white_fill
        for c_idx, rv in enumerate(row_vals, 1):
            cell = ws_t24.cell(row=r_idx, column=c_idx, value=_xlsx_safe(rv))
            cell.border = border
            cell.alignment = center_mid if c_idx == 1 else wrap_top
            if c_idx == 1 and tier_lbl in sev_fills:
                cell.fill = sev_fills[tier_lbl]
                cell.font = sev_fonts[tier_lbl]
            else:
                cell.fill = fill
                cell.font = bold_font if c_idx == 3 else body_font
        ws_t24.row_dimensions[r_idx].height = 42
    ws_t24.auto_filter.ref = f"A1:{get_column_letter(len(t24_headers))}{max(2, len(extra_rows) + 1)}"

    # ---------------- Sheet 4: Purple Team & Compliance ----------------
    ws_pt = wb.create_sheet("Purple Team & Compliance")
    pt_headers = [
        "ID", "Severity", "Title", "Endpoint", "MITRE ATT&CK Tactic", "MITRE ATT&CK Technique",
        "SIEM / Sigma Detection Logic", "Immediate WAF / Gateway Virtual Patch", "CI/CD Regression Guard",
        "OWASP Web", "OWASP API", "ASVS v5", "SOC 2", "ISO 27001:2022", "PCI-DSS v4.0",
    ]
    pt_widths = [13, 12, 36, 32, 26, 36, 52, 50, 48, 28, 28, 22, 16, 16, 18]
    _style_table(ws_pt, pt_headers, pt_widths, 1)

    for r_idx, (v, _) in enumerate(tier1_confirmed, 2):
        vid = str(v.get("id") or f"vuln-{r_idx - 1:04d}")
        sev = str(v.get("severity") or "info").upper()
        pt = _map_purple_team_defense(v)
        cm = _map_compliance_controls(v)
        vals = [
            vid, sev, str(v.get("title") or vid), str(v.get("endpoint") or v.get("target") or domain),
            pt["tactic"], pt["technique"], pt["siem"], pt["waf"], pt["regression"],
            cm["owasp_web"], cm["owasp_api"], cm["asvs"], cm["soc2"], cm["iso27001"], cm["pci_dss"],
        ]
        fill = zebra_fill if r_idx % 2 == 0 else white_fill
        for c_idx, rv in enumerate(vals, 1):
            cell = ws_pt.cell(row=r_idx, column=c_idx, value=_xlsx_safe(rv))
            cell.border = border
            cell.alignment = center_mid if c_idx in (1, 2) else wrap_top
            if c_idx == 2 and sev in sev_fills:
                cell.fill = sev_fills[sev]
                cell.font = sev_fonts[sev]
            else:
                cell.fill = fill
                cell.font = bold_font if c_idx in (1, 3) else body_font
        ws_pt.row_dimensions[r_idx].height = 56
    ws_pt.auto_filter.ref = f"A1:{get_column_letter(len(pt_headers))}{max(2, len(tier1_confirmed) + 1)}"

    # ---------------- Sheet 5: Remediation SLA Plan ----------------
    ws_sla = wb.create_sheet("Remediation SLA Plan")
    sla_headers = ["Priority", "Target SLA", "Severity", "Finding ID", "Title", "Endpoint", "Action Required", "Owner", "Status"]
    sla_widths = [12, 18, 12, 14, 40, 34, 52, 18, 14]
    _style_table(ws_sla, sla_headers, sla_widths, 1)

    sla_rows = []
    for v in p0:
        sla_rows.append(("P0", "24–72 Hours", str(v.get("severity") or "").upper(), str(v.get("id") or ""), _redact_sync_text(v.get("title") or ""), str(v.get("endpoint") or domain), _redact_sync_text(v.get("remediation") or v.get("remediation_steps") or "Remediate root cause & apply WAF rule"), "Unassigned", "Open"))
    for v in p1:
        sla_rows.append(("P1", "7–14 Days", "MEDIUM", str(v.get("id") or ""), _redact_sync_text(v.get("title") or ""), str(v.get("endpoint") or domain), _redact_sync_text(v.get("remediation") or v.get("remediation_steps") or "Apply server-side fix & regression test"), "Unassigned", "Open"))
    for v in p2:
        sla_rows.append(("P2", "30 Days", "LOW", str(v.get("id") or ""), _redact_sync_text(v.get("title") or ""), str(v.get("endpoint") or domain), _redact_sync_text(v.get("remediation") or v.get("remediation_steps") or "Harden configuration"), "Unassigned", "Open"))
    for item in tier2_possible[:15]:
        sla_rows.append(("P2", "30 Days", "TIER 2 - POSSIBLE", "VERIFY", item["title"], domain, f"Manual secondary verification: {item['detail']}", "Unassigned", "Verify"))

    for r_idx, rv in enumerate(sla_rows, 2):
        sev_k = rv[2]
        fill = zebra_fill if r_idx % 2 == 0 else white_fill
        for c_idx, val in enumerate(rv, 1):
            cell = ws_sla.cell(row=r_idx, column=c_idx, value=_xlsx_safe(val))
            cell.border = border
            cell.alignment = center_mid if c_idx in (1, 2, 3, 4, 8, 9) else wrap_top
            if c_idx == 3 and sev_k in sev_fills:
                cell.fill = sev_fills[sev_k]
                cell.font = sev_fonts[sev_k]
            else:
                cell.fill = fill
                cell.font = bold_font if c_idx in (1, 5) else body_font
        ws_sla.row_dimensions[r_idx].height = 46
    ws_sla.auto_filter.ref = f"A1:{get_column_letter(len(sla_headers))}{max(2, len(sla_rows) + 1)}"

    # Atomic save so live 4-second sync never leaves a partial/corrupted workbook
    out_path = dest_dir / "VULNERABILITIES_REPORT.xlsx"
    tmp_path = dest_dir / ".VULNERABILITIES_REPORT.tmp.xlsx"
    try:
        wb.save(str(tmp_path))
        os.replace(tmp_path, out_path)
    except Exception:
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass


def _norm_finding_key(v: dict) -> str:
    title = re.sub(r"\s+", " ", str(v.get("title") or "").strip().lower())
    ep = re.sub(r"\s+", " ", str(v.get("endpoint") or "").strip().lower())
    return f"{title}|{ep}"


def _compute_run_delta(dest_dir: Path, archive_rel: str, curr_tier1: list[dict]) -> dict:
    """Compare current Tier 1 findings against the previous archived scan under runs/."""
    out = {"prev_run": "", "new": [], "fixed": [], "persistent": []}
    runs_root = dest_dir / "runs" if (dest_dir / "runs").is_dir() else (dest_dir.parent if dest_dir.parent.name == "runs" else None)
    if not runs_root or not runs_root.is_dir():
        return out
    curr_snap_name = Path(archive_rel).name
    candidates = sorted(
        [d for d in runs_root.iterdir() if d.is_dir() and d.name != curr_snap_name and (d / "vulnerabilities.json").is_file()],
        key=lambda d: d.stat().st_mtime,
        reverse=True,
    )
    if not candidates:
        return out
    prev_dir = candidates[0]
    prev_raw = _load_json_safe(prev_dir / "vulnerabilities.json", [])
    if isinstance(prev_raw, dict):
        prev_raw = prev_raw.get("vulnerabilities") or prev_raw.get("findings") or []
    if not isinstance(prev_raw, list):
        return out

    prev_map = {
        _norm_finding_key(v): _redact_sync_text(v.get("title") or v.get("id") or "Finding")
        for v in prev_raw
        if isinstance(v, dict)
        and str(v.get("severity") or "info").lower() != "info"
        and str(v.get("validation_status") or v.get("classification") or "").strip().lower() not in ("false positive", "false_positive", "rejected", "unverified", "awaiting_verification")
    }
    curr_map = {
        _norm_finding_key(v): _redact_sync_text(v.get("title") or v.get("id") or "Finding")
        for v in curr_tier1
    }
    out["prev_run"] = prev_dir.name
    out["new"] = [curr_map[k] for k in curr_map if k not in prev_map]
    out["fixed"] = [prev_map[k] for k in prev_map if k not in curr_map]
    out["persistent"] = [curr_map[k] for k in curr_map if k in prev_map]
    return out


def _render_enterprise_dashboard_html(
    *,
    dest_dir: Path,
    domain: str,
    overall_risk: str,
    targets: list[str],
    run_meta: dict,
    run_dir: Path,
    now_str: str,
    tier1_confirmed: list[tuple[dict, str]],
    tier2_possible: list[dict],
    tier3_maybe: list[dict],
    tier4_info: list[dict],
    fp_eliminated: list[dict],
    todo_stats: dict,
    todos_count: int,
    tm_count: int,
    cov_entries: int,
    cov_gaps: int,
    notes_count: int,
    agent_count: int,
    reqs: int,
    in_tok: int,
    out_tok: int,
    tot_tok: int,
    p0: list[dict],
    p1: list[dict],
    p2: list[dict],
    delta: dict,
) -> None:
    """Write a self-contained offline CISO-grade interactive HTML Executive Dashboard."""
    e = html.escape
    t1_sevs = [str(v.get("severity") or "info").lower() for v, _ in tier1_confirmed]
    c_crit = sum(1 for s in t1_sevs if s == "critical")
    c_high = sum(1 for s in t1_sevs if s == "high")
    c_med = sum(1 for s in t1_sevs if s == "medium")
    c_low = sum(1 for s in t1_sevs if s == "low")
    tot_todos = max(todo_stats["total"], todos_count)
    done_pct = int(round(((todo_stats["done"] + todo_stats["skipped"]) / tot_todos) * 100)) if tot_todos else 0

    score, grade = _compute_posture_grade(tier1_confirmed, tier2_possible)
    risk_color = {
        "CRITICAL": "#ff4d6d",
        "HIGH": "#ff8c42",
        "MEDIUM": "#ffd166",
        "LOW": "#06d6a0",
    }.get(overall_risk.split()[0], "#38bdf8")

    # Unified filterable item rows
    rows_html: list[str] = []
    for idx, (v, badge) in enumerate(tier1_confirmed, 1):
        vid = str(v.get("id") or f"vuln-{idx:04d}")
        sev = str(v.get("severity") or "info").lower()
        cvss = str(v.get("cvss") or v.get("cvss_score") or "—")
        ep = (str(v.get("method") or "") + " " + str(v.get("endpoint") or v.get("target") or domain)).strip()
        title = _redact_sync_text(v.get("title") or vid)
        desc = _redact_sync_text(v.get("description") or "")[:1800]
        poc_desc = _redact_sync_text(v.get("poc_description") or "")[:2400]
        poc_code = _redact_sync_text(v.get("poc_script_code") or "")[:2400]
        counter = _redact_sync_text(v.get("counterevidence") or "")[:800]
        remed = _redact_sync_text(v.get("remediation") or v.get("remediation_steps") or "")[:1400]
        rows_html.append(
            f'<div class="item" data-tier="tier1" data-sev="{e(sev)}">'
            f'<div class="item-head" onclick="this.parentElement.classList.toggle(\'open\')">'
            f'<span class="pill tier1">TIER 1 · CONFIRMED</span>'
            f'<span class="pill sev-{e(sev)}">{e(sev.upper())} · {e(cvss)}</span>'
            f'<span class="item-title">{e(title)}</span>'
            f'<span class="item-ep">{e(ep[:58])}</span>'
            f'<span class="qa">{e(badge)}</span>'
            f'</div>'
            f'<div class="item-body">'
            f'<div class="meta-line"><b>ID:</b> <code>{e(vid)}</code> &nbsp;|&nbsp; <b>Endpoint:</b> <code>{e(ep)}</code> &nbsp;|&nbsp; <b>File:</b> <code>vulnerabilities/{e(vid)}.md</code></div>'
            f'<h4>Description &amp; Impact</h4><pre>{e(desc)}</pre>'
            + (f'<h4>Counterevidence (Anti-FP Gate 4)</h4><pre>{e(counter)}</pre>' if counter else '')
            + (f'<h4>Step-by-Step PoC</h4><pre>{e(poc_desc)}</pre>' if poc_desc else '')
            + (f'<h4>Runnable PoC Script</h4><pre class="code">{e(poc_code)}</pre>' if poc_code else '')
            + (f'<h4>Remediation</h4><pre>{e(remed)}</pre>' if remed else '')
            + (lambda pt, cm: (
                f'<h4>Purple-Team Blue Defense, MITRE ATT&amp;CK &amp; Compliance Traceability</h4>'
                f'<pre>ATT&amp;CK: {e(pt["technique"])} ({e(pt["tactic"])})\n'
                f'Standards: {e(cm["owasp_web"])} | {e(cm["owasp_api"])} | {e(cm["asvs"])}\n'
                f'Compliance: SOC 2 {e(cm["soc2"])} | ISO 27001 {e(cm["iso27001"])} | PCI-DSS v4.0 {e(cm["pci_dss"])}\n'
                f'SIEM / Log Detection: {e(pt["siem"])}\n'
                f'WAF / Gateway Containment: {e(pt["waf"])}\n'
                f'CI/CD Regression Guard: {e(pt["regression"])}</pre>'
            ))(_map_purple_team_defense(v), _map_compliance_controls(v))
            + '</div></div>'
        )

    for item in tier2_possible:
        rows_html.append(
            f'<div class="item" data-tier="tier2" data-sev="possible">'
            f'<div class="item-head" onclick="this.parentElement.classList.toggle(\'open\')">'
            f'<span class="pill tier2">TIER 2 · POSSIBLE</span>'
            f'<span class="pill sev-medium">PARTIAL / QA</span>'
            f'<span class="item-title">{e(item["title"])}</span>'
            f'<span class="item-ep">{e(item["source"])}</span>'
            f'<span class="qa"><code>{e(item["ref"])}</code></span>'
            f'</div>'
            f'<div class="item-body"><pre>{e(item["detail"])}</pre></div></div>'
        )

    for item in tier3_maybe:
        rows_html.append(
            f'<div class="item" data-tier="tier3" data-sev="maybe">'
            f'<div class="item-head" onclick="this.parentElement.classList.toggle(\'open\')">'
            f'<span class="pill tier3">TIER 3 · MAYBE</span>'
            f'<span class="pill sev-info">MANUAL REVIEW</span>'
            f'<span class="item-title">{e(item["title"])}</span>'
            f'<span class="item-ep">{e(item["source"])}</span>'
            f'<span class="qa"><code>{e(item["ref"])}</code></span>'
            f'</div>'
            f'<div class="item-body"><pre>{e(item["detail"])}</pre></div></div>'
        )

    for item in tier4_info[:40]:
        rows_html.append(
            f'<div class="item" data-tier="tier4" data-sev="info">'
            f'<div class="item-head" onclick="this.parentElement.classList.toggle(\'open\')">'
            f'<span class="pill tier4">TIER 4 · INFO</span>'
            f'<span class="pill sev-info">HARDENING</span>'
            f'<span class="item-title">{e(item["title"])}</span>'
            f'<span class="item-ep">{e(item["source"])}</span>'
            f'<span class="qa"><code>{e(item["ref"])}</code></span>'
            f'</div>'
            f'<div class="item-body"><pre>{e(item["detail"])}</pre></div></div>'
        )

    for item in fp_eliminated:
        rows_html.append(
            f'<div class="item" data-tier="fp" data-sev="fp">'
            f'<div class="item-head" onclick="this.parentElement.classList.toggle(\'open\')">'
            f'<span class="pill tier-fp">FP ELIMINATED</span>'
            f'<span class="item-title">{e(item["title"])}</span>'
            f'<span class="item-ep">{e(item["agent"])}</span>'
            f'</div>'
            f'<div class="item-body"><pre>{e(item["detail"])}</pre></div></div>'
        )

    delta_banner = ""
    if delta["prev_run"]:
        delta_banner = (
            f'<div class="delta-bar"><b>Run-over-Run Delta vs <code>{e(delta["prev_run"])}</code>:</b> '
            f'<span class="d-new">+{len(delta["new"])} NEW</span> '
            f'<span class="d-fix">&#10003; {len(delta["fixed"])} FIXED</span> '
            f'<span class="d-per">= {len(delta["persistent"])} PERSISTENT</span></div>'
        )

    def sla_list(items: list[dict]) -> str:
        if not items:
            return "<li class='muted'>None</li>"
        return "".join(
            f"<li><b>[{e(str(v.get('severity') or '').upper())}]</b> <code>{e(str(v.get('id') or ''))}</code> — {e(str(v.get('title') or ''))}</li>"
            for v in items
        )

    html_doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Security Vulnerability Dashboard — {e(domain)}</title>
<style>
:root {{ --bg:#0b1020; --panel:#121933; --panel2:#182242; --border:#27345e; --text:#e6ecf8; --muted:#94a3b8; --accent:#38bdf8; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.45; }}
.wrap {{ max-width:1340px; margin:0 auto; padding:24px; }}
.hero {{ display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:16px; background:linear-gradient(135deg,#131d3d,#0f172a); border:1px solid var(--border); border-radius:14px; padding:22px 26px; }}
.hero h1 {{ margin:0 0 6px; font-size:22px; }}
.sub {{ color:var(--muted); font-size:13px; }}
.risk-badge {{ padding:10px 18px; border-radius:10px; font-weight:800; font-size:15px; background:rgba(255,255,255,0.06); border:2px solid {risk_color}; color:{risk_color}; letter-spacing:0.5px; }}
.kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr)); gap:14px; margin:18px 0; }}
.kpi {{ background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:16px; }}
.kpi .lbl {{ font-size:12px; color:var(--muted); text-transform:uppercase; letter-spacing:0.6px; }}
.kpi .val {{ font-size:28px; font-weight:800; margin:6px 0 4px; }}
.kpi .det {{ font-size:12px; color:var(--muted); }}
.delta-bar {{ background:var(--panel2); border:1px solid var(--border); border-radius:10px; padding:12px 16px; margin-bottom:16px; font-size:13px; display:flex; flex-wrap:wrap; gap:12px; align-items:center; }}
.d-new {{ color:#ff4d6d; font-weight:700; }} .d-fix {{ color:#06d6a0; font-weight:700; }} .d-per {{ color:#ffd166; font-weight:700; }}
.controls {{ display:flex; flex-wrap:wrap; gap:8px; align-items:center; margin:16px 0; }}
.btn {{ background:var(--panel); color:var(--text); border:1px solid var(--border); border-radius:8px; padding:7px 12px; cursor:pointer; font-size:13px; font-weight:600; }}
.btn.active,.btn:hover {{ border-color:var(--accent); color:var(--accent); background:#162447; }}
.search {{ margin-left:auto; background:var(--panel); color:var(--text); border:1px solid var(--border); border-radius:8px; padding:7px 12px; min-width:240px; font-size:13px; }}
.item {{ background:var(--panel); border:1px solid var(--border); border-radius:10px; margin-bottom:10px; overflow:hidden; }}
.item-head {{ display:flex; flex-wrap:wrap; align-items:center; gap:10px; padding:12px 16px; cursor:pointer; }}
.item-head:hover {{ background:var(--panel2); }}
.item-title {{ font-weight:700; flex:1 1 280px; }}
.item-ep {{ font-family:ui-monospace,monospace; font-size:12px; color:var(--muted); }}
.qa {{ font-size:12px; color:#cbd5e1; }}
.item-body {{ display:none; padding:14px 18px 18px; border-top:1px solid var(--border); background:#0e152b; }}
.item.open .item-body {{ display:block; }}
.item-body h4 {{ margin:12px 0 6px; font-size:12px; text-transform:uppercase; color:var(--accent); letter-spacing:0.6px; }}
pre {{ margin:0; white-space:pre-wrap; word-break:break-word; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12.5px; background:#090e1d; border:1px solid #1e294d; border-radius:8px; padding:10px 12px; color:#dbeafe; }}
.pill {{ font-size:11px; font-weight:800; padding:3px 8px; border-radius:999px; letter-spacing:0.4px; }}
.tier1 {{ background:rgba(255,77,109,0.18); color:#ff758f; border:1px solid #ff4d6d; }}
.tier2 {{ background:rgba(255,209,102,0.16); color:#ffd166; border:1px solid #ffd166; }}
.tier3 {{ background:rgba(167,139,250,0.16); color:#c4b5fd; border:1px solid #a78bfa; }}
.tier4 {{ background:rgba(56,189,248,0.16); color:#7dd3fc; border:1px solid #38bdf8; }}
.tier-fp {{ background:rgba(6,214,160,0.16); color:#06d6a0; border:1px solid #06d6a0; }}
.sev-critical {{ background:#7f1d1d; color:#fecaca; }} .sev-high {{ background:#7c2d12; color:#fed7aa; }}
.sev-medium {{ background:#713f12; color:#fef08a; }} .sev-low {{ background:#14532d; color:#bbf7d0; }} .sev-info {{ background:#1e293b; color:#cbd5e1; }}
.sla-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(280px,1fr)); gap:14px; margin-top:22px; }}
.sla-card {{ background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:16px; }}
.sla-card h3 {{ margin:0 0 10px; font-size:14px; color:var(--accent); }}
.sla-card ul {{ margin:0; padding-left:18px; font-size:13px; }}
.sla-card li {{ margin-bottom:6px; }}
.muted {{ color:var(--muted); }}
code {{ font-family:ui-monospace,monospace; font-size:12px; color:#93c5fd; }}
.meta-line {{ font-size:12.5px; color:var(--muted); margin-bottom:8px; }}
</style>
</head>
<body>
<div class="wrap">
  <div class="hero">
    <div>
      <h1>Security Vulnerability Assessment &amp; Findings — <code>{e(domain)}</code></h1>
      <div class="sub">Targets: {e(', '.join(t for t in targets if t) or domain)} &nbsp;|&nbsp; Run: <code>{e(str(run_meta.get('run_name') or run_dir.name))}</code> &nbsp;|&nbsp; Status: <b>{e(str(run_meta.get('status') or 'running'))}</b> &nbsp;|&nbsp; Synced: {e(now_str)} &nbsp;|&nbsp; <a href="{e(infer_combined_pdf_filename(dest_dir, domain, run_dir))}" style="color:#38bdf8;font-weight:700;text-decoration:none;">&#128196; {e(infer_combined_pdf_filename(dest_dir, domain, run_dir))}</a></div>
    </div>
    <div class="risk-badge">GRADE: {e(grade)} ({score}/100) &nbsp;|&nbsp; RISK: {e(overall_risk)}</div>
  </div>

  <div class="kpis">
    <div class="kpi"><div class="lbl">Tier 1 · Confirmed</div><div class="val" style="color:#ff758f">{len(tier1_confirmed)}</div><div class="det">Crit: {c_crit} · High: {c_high} · Med: {c_med} · Low: {c_low}</div></div>
    <div class="kpi"><div class="lbl">Tier 2 · Possible / QA</div><div class="val" style="color:#ffd166">{len(tier2_possible)}</div><div class="det">Partial proof or SPA/FP review</div></div>
    <div class="kpi"><div class="lbl">Tier 3 · Maybe</div><div class="val" style="color:#c4b5fd">{len(tier3_maybe)}</div><div class="det">Blocked / manual review leads</div></div>
    <div class="kpi"><div class="lbl">Tier 4 · Info &amp; FP Dropped</div><div class="val" style="color:#7dd3fc">{len(tier4_info)} <span style="font-size:15px;color:#06d6a0">/ {len(fp_eliminated)} FP</span></div><div class="det">Hardening intel &amp; eliminated FPs</div></div>
    <div class="kpi"><div class="lbl">Coverage &amp; AI Telemetry</div><div class="val" style="color:#38bdf8">{done_pct}%</div><div class="det">TODOs: {todo_stats['done']}/{tot_todos} · {agent_count} agents · {reqs} reqs ({_fmt_tok_compact(tot_tok)} tok)</div></div>
  </div>

  {delta_banner}

  <div class="controls">
    <button class="btn active" onclick="setTier('all',this)">All ({len(rows_html)})</button>
    <button class="btn" onclick="setTier('tier1',this)">Tier 1 Confirmed ({len(tier1_confirmed)})</button>
    <button class="btn" onclick="setTier('tier2',this)">Tier 2 Possible ({len(tier2_possible)})</button>
    <button class="btn" onclick="setTier('tier3',this)">Tier 3 Maybe ({len(tier3_maybe)})</button>
    <button class="btn" onclick="setTier('tier4',this)">Tier 4 Info ({len(tier4_info)})</button>
    <button class="btn" onclick="setTier('fp',this)">Eliminated FPs ({len(fp_eliminated)})</button>
    <input class="search" id="q" placeholder="Filter by title, endpoint, severity..." oninput="applyFilter()">
  </div>

  <div id="list">{''.join(rows_html) if rows_html else '<div class="kpi muted">No findings recorded yet.</div>'}</div>

  <div class="sla-grid">
    <div class="sla-card"><h3>P0 · Immediate (24–72 Hours)</h3><ul>{sla_list(p0)}</ul></div>
    <div class="sla-card"><h3>P1 · Short-Term (7–14 Days)</h3><ul>{sla_list(p1)}</ul></div>
    <div class="sla-card"><h3>P2 · Medium-Term (30 Days)</h3><ul>{sla_list(p2)}</ul></div>
    <div class="sla-card"><h3>P3 · Strategic (60–90 Days)</h3><ul><li>Resolve Tier 4 headers/TLS/DNS hardening items ({len(tier4_info)}).</li><li>Add CI/CD regression tests for every remediated Tier 1 vulnerability.</li><li>Coverage: {tm_count} threat model(s), {cov_entries} coverage entries ({cov_gaps} gaps), {notes_count} notes.</li></ul></div>
  </div>
</div>
<script>
let activeTier = 'all';
function setTier(t, el) {{
  activeTier = t;
  document.querySelectorAll('.controls .btn').forEach(b => b.classList.remove('active'));
  el.classList.add('active');
  applyFilter();
}}
function applyFilter() {{
  const q = (document.getElementById('q').value || '').toLowerCase();
  document.querySelectorAll('#list .item').forEach(it => {{
    const tierOk = activeTier === 'all' || it.dataset.tier === activeTier;
    const textOk = !q || it.textContent.toLowerCase().includes(q);
    it.style.display = (tierOk && textOk) ? '' : 'none';
  }});
}}
</script>
</body>
</html>
"""
    (dest_dir / "ENTERPRISE_DASHBOARD.html").write_text(html_doc, encoding="utf-8")


def render_agent_communication_and_intelligence_md(run_dir: Path, dest_dir: Path) -> None:
    """
    Render `AGENT_COMMUNICATION_AND_INTELLIGENCE.md` summarizing live Root <-> Subagent
    delegations, subagent `agent_finish` findings/recommendations/open items, loaded Skills,
    invoked MCP tools, executed Methodologies, communicated TTPs, and Live Verification Queue status.
    """
    try:
        _home_s = _resolve_ctf_home_safe()
        if _home_s not in sys.path:
            sys.path.insert(0, _home_s)
        from nexus.live_finding_lifecycle import _redact_live_evidence, find_project_and_run_for_native_dir
        from nexus.visual_brain_telemetry import build_agents_view, build_mcp_view, build_methodologies_view
    except Exception:
        return

    try:
        pdir, rid = find_project_and_run_for_native_dir(run_dir)
        pid = pdir.name if pdir else ""
        ag_view = build_agents_view(pid)
        mcp_view = build_mcp_view(pid)
        meth_view = build_methodologies_view(pid)
    except Exception:
        return

    comms = ag_view.get("communications") or []
    handoffs = ag_view.get("subagent_handoffs") or []
    skills_used = ag_view.get("skills_used_in_run") or []
    ttps_comm = ag_view.get("ttps_communicated") or []
    funnel = meth_view.get("funnel") or {}
    mcp_tools_used = [
        t for t in (mcp_view.get("tools") or [])
        if (int(t.get("successful_calls") or 0) + int(t.get("active_calls") or 0) + int(t.get("failed_calls") or 0)) > 0
    ]

    q_path = dest_dir / "LIVE_VERIFICATION_QUEUE.json"
    q_doc = {}
    if q_path.is_file():
        try:
            q_doc = json.loads(q_path.read_text(encoding="utf-8", errors="ignore"))
        except Exception:
            q_doc = {}
    q_counts = q_doc.get("counts") or {}

    lines = [
        "# Multi-Agent Investigation, Verification & Evidence Log",
        "",
        f"- **Project / Run:** `{pid or 'STANDALONE'}` / `{rid or run_dir.name}`",
        f"- **Live Session Agents:** `{ag_view.get('live_session_agents_count', 0)}` spawned (`{ag_view.get('live_running_count', 0)}` currently executing)",
        f"- **Inter-Agent Communications Recorded:** `{ag_view.get('communications_count', len(comms))}` (`create_agent` delegations, `send_message_to_agent`, `agent_finish` handoffs, MCP coordination)",
        f"- **Structured Subagent Handoffs (`agent_finish`):** `{ag_view.get('subagent_handoffs_count', len(handoffs))}`",
        f"- **Skills Active in Run (`{len(skills_used)}`):** " + (", ".join(f"`{s}`" for s in skills_used[:24]) if skills_used else "_None loaded yet_"),
        f"- **Methodologies Funnel:** `{funnel.get('registered', 180)}` registered → `{funnel.get('dispatched', 0)}` dispatched → `{funnel.get('executed', 0)}` executed → `{funnel.get('tool_invoked', 0)}` CLI executions (`{funnel.get('findings_reviewed', 0)}` findings reviewed)",
        f"- **TTPs & Standards Communicated (`{len(ttps_comm)}`):** " + (", ".join(f"`{t}`" for t in ttps_comm[:28]) if ttps_comm else "_Auto-mapped on finding/coverage events_"),
        f"- **MCP Tools Invoked (`{len(mcp_tools_used)} / {mcp_view.get('tools_count', 26)}`):** "
        + (", ".join(f"`{t['tool_name']}` ({int(t.get('successful_calls',0))+int(t.get('active_calls',0))}x)" for t in mcp_tools_used) if mcp_tools_used else "_Standby (available via 1-step `call_mcp`)_"),
        "",
        "## 1. Live Promising → Confirmed Vulnerability Verification Summary",
        "",
        f"- **Evaluated:** `{q_counts.get('evaluated', 0)}` | **Confirmed (AG-12 Sealed):** `{q_counts.get('confirmed', 0)}` | "
        f"**False Positives Archived:** `{q_counts.get('false_positive', 0)}` | **Scope-Gated:** `{q_counts.get('policy_blocked_out_of_scope', 0)}` | "
        f"**Inconclusive / Partial Signal:** `{q_counts.get('inconclusive', 0)}` | **Awaiting AG-12:** `{q_counts.get('awaiting_independent_ag12', 0)}`",
        "",
    ]

    if q_doc.get("items"):
        lines.extend([
            "| Finding ID | Live State | Severity | Discoverer | Verified / Reviewed By | Rationale |",
            "|---|---|---|---|---|---|",
        ])
        for it in q_doc.get("items") or []:
            rsn = _redact_live_evidence(str(it.get("reason") or "")).replace("|", "/").replace("\n", " ")[:170]
            lines.append(
                f"| `{it.get('finding_id')}` | **`{it.get('live_state')}`** | `{str(it.get('severity','')).upper()}` | "
                f"`{it.get('discoverer_agent','')}` | `{it.get('verified_by') or 'Pending AG-12'}` | {rsn} |"
            )
        lines.append("")

    lines.extend([
        "## 2. Subagent → Root Structured Handoffs & Recommendations (`agent_finish`)",
        "",
    ])
    notable_ho = [h for h in handoffs if (h.get("findings") or h.get("final_recommendations") or h.get("open_items"))]
    if notable_ho:
        for h in notable_ho[-20:]:
            lines.append(f"### `{h.get('agent_name')}` (`{h.get('agent_id')}`) → `{h.get('to_parent_name') or 'Root Agent'}`")
            if h.get("result_summary"):
                lines.append(f"- **Summary:** {_redact_live_evidence(str(h['result_summary']))}")
            for f_str in (h.get("findings") or [])[:4]:
                lines.append(f"- **Subagent Finding Signal:** {_redact_live_evidence(str(f_str))}")
            for r_str in (h.get("final_recommendations") or [])[:4]:
                lines.append(f"- **Recommendation to Root:** {_redact_live_evidence(str(r_str))}")
            for o_str in (h.get("open_items") or [])[:3]:
                lines.append(f"- **Open Item / Limitation:** {_redact_live_evidence(str(o_str))}")
            lines.append("")
    else:
        lines.extend(["_No structured subagent handoff recommendations recorded yet._", ""])

    lines.extend([
        "## 3. Recent Root ↔ Subagent Delegation & Message Log",
        "",
        "| Msg # | Channel | From | To | Task / Message Summary |",
        "|---|---|---|---|---|",
    ])
    for cm in comms[-40:]:
        sm_c = _redact_live_evidence(str(cm.get("summary") or "")).replace("|", "/").replace("\n", " ")[:150]
        lines.append(
            f"| `{cm.get('msg_id','')}` | `{cm.get('channel','')}` | `{cm.get('from_agent_name','')}` | `{cm.get('to_agent_name','')}` | {sm_c} |"
        )
    lines.append("")

    out_p = dest_dir / "AGENT_COMMUNICATION_AND_INTELLIGENCE.md"
    txt_out = "\n".join(lines) + "\n"
    if not out_p.is_file() or out_p.read_text(encoding="utf-8", errors="ignore") != txt_out:
        out_p.write_text(txt_out, encoding="utf-8")


def _log_sync_error(dest_dir: Path, stage: str, exc: BaseException) -> None:
    try:
        err_p = dest_dir / ".desktop_sync_errors.log"
        ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        line = f"[{ts}] {stage}: {type(exc).__name__}: {exc}\n"
        prev = err_p.read_text(encoding="utf-8", errors="ignore").splitlines()[-40:] if err_p.is_file() else []
        prev.append(line.rstrip())
        err_p.write_text("\n".join(prev) + "\n", encoding="utf-8")
    except Exception:
        pass


def _cleanup_stale_tmp_files(dest_dir: Path) -> None:
    """Remove orphaned `.tmp.<dead_pid>` PDF/HTML/MD artifacts left behind by killed sync runs."""
    try:
        for p in dest_dir.glob(".*.tmp.*"):
            if not p.is_file():
                continue
            m = re.search(r"\.tmp\.(\d+)$", p.name)
            if m:
                tpid = int(m.group(1))
                if not pid_alive(tpid):
                    p.unlink(missing_ok=True)
    except Exception:
        pass


def sync_run_to_dest(
    run_dir: Path,
    dest_dir: Path,
    domain: str,
    archive_rel: str,
    *,
    skip_live_eval: bool = False,
    skip_pdf_render: bool = False,
) -> None:
    dest_dir.mkdir(parents=True, exist_ok=True)
    _cleanup_stale_tmp_files(dest_dir)

    # 1. Copy every regular file at top level of run_dir (report, sarif, json, csv, log, etc.)
    sync_raw_db = os.environ.get("STRIX_SYNC_RAW_STATE_DB", "").strip() == "1"
    for item in run_dir.iterdir():
        if item.is_file():
            if item.name == "penetration_test_report.md":
                raw_pr = item.read_text(encoding="utf-8", errors="ignore")
                clean_pr = re.sub(
                    r"(?i)\b(?:STRIX Enterprise Autonomous VAPT|STRIX Autonomous|STRIX Security Assessment|Project STRIX|Generated by STRIX|STRIX Engine)\b",
                    "Vulnerability Assessment Report & Findings",
                    raw_pr,
                )
                clean_pr = re.sub(r"(?i)\bstrix\b(?![_-](?:runs|work|reports)|\.real|\.py)", "Assessment", clean_pr)
                clean_pr = clean_pr.rstrip() + "\n\n---\n\n_End of Vulnerability Report & Findings._\n"
                target_pr = dest_dir / item.name
                if not target_pr.is_file() or target_pr.read_text(encoding="utf-8", errors="ignore") != clean_pr:
                    target_pr.write_text(clean_pr, encoding="utf-8")
            else:
                copy_if_changed(item, dest_dir / item.name)
        elif item.is_dir():
            sub_dest = dest_dir / ("raw_state" if item.name == ".state" else item.name)
            sub_dest.mkdir(parents=True, exist_ok=True)
            for sub in item.rglob("*"):
                if sub.is_file():
                    if item.name == ".state" and not sync_raw_db and sub.name.startswith("agents.db"):
                        # Do not mirror unredacted SQLite transcript DB onto ~/Desktop by default
                        continue
                    rel = sub.relative_to(item)
                    copy_if_changed(sub, sub_dest / rel)

    # 1b. Live finding reconciliation: newly discovered findings immediately appear in
    #     vulnerabilities/; verified REAL findings stay; verified FALSE POSITIVES are removed
    #     from vulnerabilities/ and archived as formatted documents in false_positives/ with
    #     a clear FALSE POSITIVE comment banner (strictly read-only on source run_dir).
    try:
        from nexus.live_finding_lifecycle import reconcile_live_findings_to_dest
        reconcile_live_findings_to_dest(run_dir, dest_dir, skip_live_eval=skip_live_eval)
    except Exception as _exc_rec:
        _log_sync_error(dest_dir, "reconcile_live_findings_to_dest", _exc_rec)

    # 2. Render readable Markdown from .state/*.json
    state_dir = run_dir / ".state"
    tm_count = render_threat_models_md(state_dir, dest_dir / "THREAT_MODEL.md")
    notes_count = render_notes_md(state_dir, dest_dir / "NOTES.md")
    todos_count = render_todos_md(state_dir, dest_dir / "TODOS.md")
    render_agent_communication_and_intelligence_md(run_dir, dest_dir)

    # 3. Render live executive & enterprise 4-tier summaries
    render_summary_md(domain, run_dir, dest_dir, tm_count, notes_count, todos_count, archive_rel)
    render_enterprise_summary_md(domain, run_dir, dest_dir, tm_count, notes_count, todos_count, archive_rel)

    # 4. Combine all individual finding files (vulnerabilities/*.md) into one print-ready `<targetname>-<type>.pdf`
    if not skip_pdf_render:
        try:
            _home_s = _resolve_ctf_home_safe()
            if _home_s not in sys.path:
                sys.path.insert(0, _home_s)
            from enterprise.combined_findings_pdf import generate_combined_findings_pdf

            pdf_name = infer_combined_pdf_filename(dest_dir, domain, run_dir, ext="pdf")
            html_name = infer_combined_pdf_filename(dest_dir, domain, run_dir, ext="html")
            md_name = infer_combined_pdf_filename(dest_dir, domain, run_dir, ext="md")
            mirror_list: list[Path] = []
            if pdf_name != "ALL_FINDINGS_COMBINED.pdf":
                mirror_list.append(dest_dir / "ALL_FINDINGS_COMBINED.pdf")
            if (dest_dir / "vulnerabilities").is_dir():
                mirror_list.append(dest_dir / "vulnerabilities" / pdf_name)
            _sync_q_meta = _load_json_safe(dest_dir / "LIVE_VERIFICATION_QUEUE.json", {})
            _sync_pid = str(
                (_sync_q_meta.get("project_id") if isinstance(_sync_q_meta, dict) else "")
                or os.environ.get("STRIX_ACTIVE_PROJECT_ID", "")
            ).strip()
            _sync_rid = str(
                (_sync_q_meta.get("run_id") if isinstance(_sync_q_meta, dict) else "")
                or os.environ.get("STRIX_ACTIVE_RUN_ID", "")
                or run_dir.name
            ).strip()
            generate_combined_findings_pdf(
                dest_dir,
                output_pdf_path=dest_dir / pdf_name,
                output_html_path=dest_dir / html_name,
                output_md_path=dest_dir / md_name,
                mirror_pdf_paths=mirror_list,
                domain=domain,
                project_id=_sync_pid,
                run_id=_sync_rid,
                skip_if_unchanged=True,
            )
        except Exception as _exc_pdf:
            _log_sync_error(dest_dir, "generate_combined_findings_pdf", _exc_pdf)

    # 5. Phase 5.4: Throttled (<= 1/90s) crash-resilient incremental learning checkpoint during live CLI runs
    # Enforces 90s cooldown both in-memory (watch daemon) and on-disk (short-lived sync-once subprocesses).
    try:
        active_pid = os.environ.get("STRIX_ACTIVE_PROJECT_ID", "").strip()
        active_rid = os.environ.get("STRIX_ACTIVE_RUN_ID", "").strip()
        if (
            active_pid
            and not os.environ.get("STRIX_DISABLE_GLOBAL_LEARNING")
            and os.environ.get("STRIX_TEST_ISOLATION", "0") != "1"
        ):
            ckpt_map = globals().setdefault("_DESKTOP_LEARNING_CKPT_TS", {})
            now_m = time.monotonic()
            now_w = time.time()
            ck_key = f"{active_pid}:{active_rid or run_dir.name}"
            in_mem_ok = (ck_key not in ckpt_map) or ((now_m - float(ckpt_map[ck_key])) >= 90.0)
            if in_mem_ok:
                explicit_pdir = os.environ.get("STRIX_ACTIVE_PROJECT_DIR", "").strip()
                projects_root = Path(os.environ.get("STRIX_PROJECTS_DIR", "").strip() or os.path.join(_resolve_ctf_home_safe(), "ctf_projects"))
                pdir = Path(explicit_pdir) if explicit_pdir else (projects_root / active_pid)
                if pdir.is_dir():
                    safe_rk = re.sub(r"[^A-Za-z0-9_.-]+", "_", active_rid or run_dir.name)[:64]
                    stamp_p = pdir / f".learning_ckpt_{safe_rk}.stamp"
                    disk_ok = True
                    if stamp_p.is_file():
                        try:
                            disk_ok = (now_w - stamp_p.stat().st_mtime) >= 90.0
                        except OSError:
                            disk_ok = True
                    ckpt_map[ck_key] = now_m
                    if disk_ok:
                        try:
                            stamp_p.write_text(f"{now_w:.3f}\n", encoding="utf-8")
                        except OSError:
                            pass
                        _home_s2 = _resolve_ctf_home_safe()
                        if _home_s2 not in sys.path:
                            sys.path.insert(0, _home_s2)
                        from enterprise.state import AssessmentStateStore
                        from nexus.native_bridge import reconcile_native_strix_telemetry
                        store = AssessmentStateStore(pdir)
                        reconcile_native_strix_telemetry(store, str(run_dir), run_id=active_rid)
    except Exception:
        pass


def find_active_run_dir(runs_dir: Path, baseline: set[str], explicit_run: str = "") -> Path | None:
    if explicit_run:
        cand = runs_dir / explicit_run
        if cand.is_dir():
            return cand
        p = Path(explicit_run)
        if p.is_dir():
            return p
    if not runs_dir.is_dir():
        return None
    new_dirs = [
        d for d in runs_dir.iterdir()
        if d.is_dir() and d.name not in baseline
    ]
    if not new_dirs:
        return None
    new_dirs.sort(key=lambda d: d.stat().st_mtime, reverse=True)
    return new_dirs[0]


def pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def cmd_init(args: argparse.Namespace) -> int:
    targets = list(args.target)
    for tl in args.target_list:
        p = Path(tl).expanduser()
        if p.is_file():
            for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    targets.append(line)

    runs_dir = Path(args.runs_dir).expanduser()
    domain = ""
    resumed_rdir: Path | None = None
    if args.resume_run:
        rdir = find_active_run_dir(runs_dir, set(), args.resume_run)
        if rdir:
            resumed_rdir = rdir
            domain = extract_domain_from_run_json(rdir) or sanitize_folder_name(rdir.name)
    if not domain:
        domain = extract_domain_folder(targets)

    category, report_type = classify_report_type(
        targets,
        prompt=getattr(args, "prompt", "") or "",
        domain=domain,
        run_dir=resumed_rdir,
        explicit_category=getattr(args, "category", "") or "",
    )
    domain_dir = resolve_report_dir(
        domain,
        targets,
        prompt=getattr(args, "prompt", "") or "",
        run_dir=resumed_rdir,
        explicit_category=category,
        base_dir=DESKTOP_BASE,
    )
    domain_dir.mkdir(parents=True, exist_ok=True)
    (domain_dir / "runs").mkdir(parents=True, exist_ok=True)

    baseline = sorted(d.name for d in runs_dir.iterdir() if d.is_dir()) if runs_dir.is_dir() else []
    stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")

    print(json.dumps({
        "domain": domain,
        "category": category,
        "report_type": report_type,
        "folder_name": domain_dir.name,
        "domain_dir": str(domain_dir),
        "baseline": baseline,
        "stamp": stamp,
    }))
    return 0


def _canonicalize_sync_domain_dir(domain_dir: Path, domain: str, run_dir: Path | None) -> Path:
    """Ensure Desktop category sync paths always follow `<site_name>--<web|app|ios|ctf>` format."""
    if domain_dir.parent.name in REPORT_CATEGORY_DIRS and not _REPORT_TYPE_SUFFIX_RE.search(domain_dir.name):
        _, rtype = classify_report_type(
            [domain],
            domain=domain,
            run_dir=run_dir,
            explicit_category=domain_dir.parent.name,
        )
        return domain_dir.parent / format_report_folder_name(domain_dir.name, rtype)
    return domain_dir


def do_sync(domain: str, domain_dir: Path, runs_dir: Path, baseline: set[str], stamp: str, resume_run: str = "") -> bool:
    run_dir = find_active_run_dir(runs_dir, baseline, resume_run)
    if not run_dir:
        return False
    domain_dir = _canonicalize_sync_domain_dir(domain_dir, domain, run_dir)
    domain_dir.mkdir(parents=True, exist_ok=True)
    (domain_dir / "runs").mkdir(parents=True, exist_ok=True)
    # Reuse existing canonical archive directory for this exact native run slug if already created,
    # preventing 9-20 duplicate timestamped folders for a single scan.
    runs_sub = domain_dir / "runs"
    existing_for_slug = (
        sorted([d for d in runs_sub.iterdir() if d.is_dir() and d.name.endswith(f"_{run_dir.name}")], key=lambda p: p.name)
        if runs_sub.is_dir()
        else []
    )
    if existing_for_slug:
        archive_dir = existing_for_slug[0]
        archive_rel = f"runs/{archive_dir.name}"
    else:
        archive_rel = f"runs/{stamp}_{run_dir.name}"
        archive_dir = domain_dir / archive_rel
    # Mirror to BOTH latest domain top-level directory AND canonical run archive WITHOUT
    # running evaluate_and_confirm_live_findings twice or rendering WeasyPrint PDFs 4-5 times!
    sync_run_to_dest(run_dir, domain_dir, domain, archive_rel, skip_live_eval=False, skip_pdf_render=False)
    sync_run_to_dest(run_dir, archive_dir, domain, archive_rel, skip_live_eval=True, skip_pdf_render=True)
    # Mirror freshly rendered combined & enterprise PDF/HTML/MD/sig artifacts from domain_dir -> archive_dir
    try:
        pdf_name = infer_combined_pdf_filename(domain_dir, domain, run_dir, ext="pdf")
        html_name = infer_combined_pdf_filename(domain_dir, domain, run_dir, ext="html")
        md_name = infer_combined_pdf_filename(domain_dir, domain, run_dir, ext="md")
        _mirror_names = (
            pdf_name,
            html_name,
            md_name,
            "Enterprise_Vulnerability_Findings_Report.pdf",
            "Enterprise_Vulnerability_Findings_Report.md",
            ".all_findings_combined.sig.json",
        )
        for _mn in _mirror_names:
            src_m = domain_dir / _mn
            if src_m.is_file():
                copy_if_changed(src_m, archive_dir / _mn)
        if (archive_dir / "vulnerabilities").is_dir():
            for _mp in (pdf_name, "Enterprise_Vulnerability_Findings_Report.pdf"):
                src_m = domain_dir / _mp
                if src_m.is_file():
                    copy_if_changed(src_m, archive_dir / "vulnerabilities" / _mp)
    except Exception as _exc_mir:
        _log_sync_error(archive_dir, "mirror_pdfs_to_archive", _exc_mir)
    try:
        import strix_portfolio as _sp
        portfolio_root = DESKTOP_BASE if domain_dir.parent.name in REPORT_CATEGORY_DIRS else domain_dir.parent
        _sp.generate_portfolio(portfolio_root)
    except Exception:
        pass
    return True


_REAL_FLAG_RX = re.compile(
    r"\b(?:CTF|FLAG|HTB|THM|PICOCTF)\{[A-Za-z0-9_.\-:!@#$%^&+=?/]{4,160}\}",
    re.IGNORECASE,
)
_PLACEHOLDER_FLAG_TOKENS = (
    "<", ">", "..", "your_flag", "flag_here", "placeholder", "example",
    "24hex", "unique_token", "theme", "xxxx", "token_here", "fake", "dummy",
    "decoy", "red_herring", "hex_token",
)
_DUMMY_FLAG_SUFFIXES = (
    "_test}", "_demo}", "_sample}", "_example}", "_placeholder}", "_dummy}", "_fake}",
)
_HEX_TAIL_RX = re.compile(r"_([0-9a-f]{12,40})\}$", re.IGNORECASE)
_DUMMY_HEX_SUBSTRS = (
    "0123456789abcdef",
    "1234567890abcdef",
    "abcdef0123456789",
    "abcdef1234567890",
    "deadbeef",
    "cafebabe",
    "feedface",
    "badc0ffe",
    "8e9f2a1b3c4d5e6f",
    "a1b2c3d4e5f6",
    "1122334455667788",
)
_REPEATED_DUMMY_FLAG_RX = re.compile(r"_(?:0{16,}|1{16,}|f{16,}|x{6,}|\?{4,})\}$", re.IGNORECASE)
_INHERITED_CTX_RX = re.compile(
    r"==\s*Inherited context from parent.*?==\s*End of inherited context\s*==",
    re.IGNORECASE | re.DOTALL,
)
_LAB_CODE_RX = re.compile(r"\b(LAB-\d{3,4})\b", re.IGNORECASE)
_URL_LAB_CODE_RX = re.compile(r"/(?:c|labs|challenge|challenges)/(LAB-\d{3,4})\b", re.IGNORECASE)
_WORKER_LAB_LABEL_RX = re.compile(r"\bworker[-_ ]+lab[-_ ]*\d{3,4}\b", re.IGNORECASE)
_URL_IN_TEXT_RX = re.compile(r"https?://[^\s<>\"'`)\]]+", re.IGNORECASE)
_HTML_LAB_TITLE_RX = re.compile(
    r"<title>\s*(LAB-\d{3,4})\s*:\s*([^<]+?)(?:\s*[—\-]+\s*STRIX[^<]*)?</title>",
    re.IGNORECASE,
)
_KNOWN_TOOL_RX = re.compile(
    r"\b(curl|python3?|requests|httpx|sqlmap|ffuf|gobuster|dirsearch|wfuzz|nmap|nikto|nuclei|agent-browser|playwright|openssl|john|hashcat|radare2|gdb|objdump|strings|binwalk|exiftool|tshark|wireshark|zsteg|steghide|jq|nc|socat)\b",
    re.IGNORECASE,
)
_VALIDATOR_OK_RX = re.compile(
    r'(?:VALID\s+FLAG\s*[—\-]+\s*Original|"valid"\s*:\s*true[^}]{0,160}"accepted"\s*:\s*true|"accepted"\s*:\s*true[^}]{0,160}"valid"\s*:\s*true)',
    re.IGNORECASE,
)
_VALIDATOR_FAIL_RX = re.compile(r'(?:"valid"\s*:\s*false|INVALID\s+FLAG)', re.IGNORECASE)
_VALIDATOR_JSON_RX = re.compile(r'\{[^{}]*"(?:verdict|valid)"\s*:[^{}]*\}', re.IGNORECASE)
_ROLLUP_LAB_LINE_RX = re.compile(r"^\s*(?:[-*•]|\d+\.)?\s*\*{0,2}(LAB-\d{3,4})\b\s*[:\-—]", re.IGNORECASE)


def _strip_inherited_context(text: str) -> str:
    """Remove parent inherited background context blocks so child telemetry stays scoped."""
    if not text:
        return ""
    return _INHERITED_CTX_RX.sub("", str(text))


def _extract_real_flags(text: str) -> list[str]:
    """Extract unique real CTF flags, strictly rejecting format templates, placeholders, regex probes & dummy hex strings."""
    cleaned = _strip_inherited_context(text)
    if not cleaned:
        return []
    out: list[str] = []
    seen: set[str] = set()
    for m in _REAL_FLAG_RX.finditer(cleaned):
        if m.start() > 0 and cleaned[m.start() - 1] == "^":
            continue
        fl = m.group(0).strip()
        low = fl.lower()
        if any(tok in low for tok in _PLACEHOLDER_FLAG_TOKENS):
            continue
        if any(low.endswith(suf) for suf in _DUMMY_FLAG_SUFFIXES):
            continue
        if _REPEATED_DUMMY_FLAG_RX.search(low):
            continue
        body = low.split("{", 1)[1][:-1] if "{" in low and low.endswith("}") else ""
        if body.endswith(("_", "-")):
            continue
        hm = _HEX_TAIL_RX.search(low)
        if hm:
            hx = hm.group(1)
            if len(set(hx)) <= 3 or any(d in hx for d in _DUMMY_HEX_SUBSTRS):
                continue
            if re.search(r"(?:0{12,}|1{12,}|f{12,}|a{12,})", hx):
                continue
        elif len(body) < 10:
            continue
        if fl not in seen:
            seen.add(fl)
            out.append(fl)
    return out


def _extract_flag_theme(flag: str) -> str:
    """Extract normalized theme identifier from `PREFIX{theme_<hex>}` or non-hex flag body."""
    s = str(flag or "").strip()
    if "{" not in s or not s.endswith("}"):
        return ""
    body = s.split("{", 1)[1][:-1].strip()
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9_\-]*?)_[0-9a-f]{12,40}$", body, re.IGNORECASE)
    if m:
        return m.group(1).lower()
    slug = re.sub(r"[^a-z0-9_\-]+", "_", body.lower()).strip("_")
    return slug[:48]


def _sanitize_chal_id_token(raw: str, fallback: str = "finding") -> str:
    """Sanitize a challenge identifier so it never contains path separators or invalid chars."""
    s = re.sub(r"[^A-Za-z0-9._\-]+", "-", str(raw or "").strip()).strip("._-")
    if not s or s in (".", ".."):
        return fallback
    return s[:72].rstrip("._-") or fallback


def _extract_matching_lines(text: str, keep_flag: str = "", allowed_lab: str = "") -> str:
    """Pull only lines/bullets relevant to `(allowed_lab, keep_flag)` out of multi-flag inventories."""
    cleaned = _strip_inherited_context(text)
    if not cleaned:
        return ""
    kf_low = keep_flag.lower() if keep_flag else ""
    al_up = allowed_lab.upper() if allowed_lab else ""
    matched: list[str] = []
    for ln in cleaned.splitlines():
        ls = ln.strip()
        if not ls:
            continue
        if kf_low and kf_low in ls.lower():
            matched.append(ls)
            continue
        if al_up and re.search(rf"\b{re.escape(al_up)}\b", _WORKER_LAB_LABEL_RX.sub(" ", ls), re.IGNORECASE):
            other_flags = [f for f in _extract_real_flags(ls) if not keep_flag or f != keep_flag]
            if not other_flags:
                matched.append(ls)
    return "\n".join(matched[:12]).strip()


def _filter_other_flags_from_text(text: str, keep_flag: str, allowed_lab: str = "") -> str:
    """Strip inherited parent blocks and drop lines carrying unrelated or dummy flags or other LAB rollup entries."""
    cleaned = _strip_inherited_context(text)
    if not cleaned:
        return ""
    al_up = allowed_lab.upper() if allowed_lab else ""
    kept_lines: list[str] = []
    for ln in cleaned.splitlines():
        raw_fls = list(dict.fromkeys(m.group(0).strip() for m in _REAL_FLAG_RX.finditer(ln)))
        if raw_fls:
            other_fls = [f for f in raw_fls if not keep_flag or f != keep_flag]
            if other_fls:
                if keep_flag and keep_flag in raw_fls:
                    rebuilt = ln
                    for of in other_fls:
                        rebuilt = rebuilt.replace(of, "[other-flag-omitted]")
                    kept_lines.append(rebuilt)
                continue
        if al_up:
            rm = _ROLLUP_LAB_LINE_RX.match(ln)
            if rm and rm.group(1).upper() != al_up:
                continue
            # Drop single-line multi-lab inventory fragments for other labs when no keep_flag present
            if not (keep_flag and keep_flag in ln):
                ln_labs = {m.group(1).upper() for m in _LAB_CODE_RX.finditer(_WORKER_LAB_LABEL_RX.sub(" ", ln))}
                if ln_labs and al_up not in ln_labs and len(ln_labs) == 1 and re.search(r"\b(?:status|flag|solved|recovered|verified)\b", ln, re.IGNORECASE):
                    continue
        kept_lines.append(ln)
    res = "\n".join(kept_lines)
    res = re.sub(r"\n{3,}", "\n\n", res).strip()
    return res


def _extract_lab_code(*texts: str) -> str:
    for t in texts:
        if not t:
            continue
        m = _LAB_CODE_RX.search(str(t))
        if m:
            return m.group(1).upper()
    return ""


def _extract_authoritative_lab_code(
    *,
    target_url: str = "",
    task_text: str = "",
    title: str = "",
    body_text: str = "",
    commands_text: str = "",
    chal_id: str = "",
    agent_name: str = "",
) -> str:
    """Resolve the true target LAB-XXX ID, preferring URL paths and task text over sequential Worker-LAB-NNN names."""
    # 1. Explicit challenge URL path is the single highest-authority identifier
    for txt in (target_url, task_text, commands_text, title, body_text):
        if not txt:
            continue
        m = _URL_LAB_CODE_RX.search(_strip_inherited_context(str(txt)))
        if m:
            return m.group(1).upper()
    # 2. Textual LAB-XXX references with Worker-LAB-NNN self-references stripped out
    for txt in (task_text, title, body_text):
        if not txt:
            continue
        cleaned = _WORKER_LAB_LABEL_RX.sub(" ", _strip_inherited_context(str(txt)))
        m = _LAB_CODE_RX.search(cleaned)
        if m:
            return m.group(1).upper()
    if chal_id and chal_id != agent_name and not chal_id.lower().startswith("worker-"):
        m = _LAB_CODE_RX.search(str(chal_id))
        if m:
            return m.group(1).upper()
    # 3. Last resort only: fall back to agent name
    return _extract_lab_code(agent_name)


def _normalize_title_key(title: str) -> str:
    s = re.sub(r"\s+", " ", str(title or "").strip()).lower()
    s = re.sub(r"[^a-z0-9]+", " ", s).strip()
    return s[:120]


def _canonical_finding_key(
    chal_id: str,
    title: str,
    agent_name: str,
    target: str,
    cand_flag: str,
    *,
    task_text: str = "",
    body_text: str = "",
    commands_text: str = "",
) -> str:
    lab = _extract_authoritative_lab_code(
        target_url=target,
        task_text=task_text,
        title=title,
        body_text=body_text,
        commands_text=commands_text,
        chal_id=chal_id,
        agent_name=agent_name,
    )
    if lab:
        return f"LAB:{lab}"
    if cand_flag:
        return f"FLAG:{cand_flag}"
    nt = _normalize_title_key(title)
    if nt and nt not in ("recorded finding", "untitled", "finding", "sarif recorded finding"):
        return f"TITLE:{nt}"
    return f"ID:{str(chal_id or '').strip().lower()}"


def _infer_tools_from_text(*texts: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for t in texts:
        if not t:
            continue
        for m in _KNOWN_TOOL_RX.finditer(str(t)):
            tok = m.group(1).lower()
            if tok == "python":
                tok = "python3"
            if tok not in seen:
                seen.add(tok)
                found.append(tok)
    return found[:16]


def _extract_target_url(*texts: str) -> str:
    for t in texts:
        if not t:
            continue
        for m in _URL_IN_TEXT_RX.finditer(_strip_inherited_context(str(t))):
            u = m.group(0).rstrip(".,;)`'\"\\")
            if "/api/student/flags/validate" not in u and "/validator" not in u:
                return u
    return ""


def _is_noisy_workspace_cmd(cmd: str) -> bool:
    cs = cmd.strip().lower()
    if any(k in cs for k in ("curl ", "python", "http://", "https://", "agent-browser", "httpx", "sqlmap", "ffuf")):
        return False
    return bool(re.match(r"^(?:ls|pwd|find\s+/workspace|cat\s+/workspace/(?:nexus_brief|scope_manifest))", cs))


def _read_agents_db_telemetry(
    state_dir: Path,
    agent_names: dict[str, str],
    agent_tasks: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Read-only extraction of per-agent & per-flag commands, validator proof, titles & agent_finish records."""
    tasks_map = agent_tasks or {}
    info: dict[str, Any] = {
        "by_sid": {},
        "by_lab": {},
        "finishes": [],
        "lab_titles": {},
        "lab_urls": {},
        "flag_intel": {},
        "cmds_by_lab": {},
        "rejected_or_invented_flags": set(),
    }
    adb = state_dir / "agents.db"
    import sqlite3 as _sq_ds
    cmd_invented_flags: set[str] = set()
    server_first_flags: set[str] = set()

    def _get_flag_rec(fl: str) -> dict[str, Any]:
        return info["flag_intel"].setdefault(fl, {
            "labs": {},
            "accepted": False,
            "diff_ws": False,
            "rejected": False,
            "server_seen": False,
            "sids": [],
            "cmds": [],
            "snips": [],
            "val_outputs": [],
            "best_lab": "",
        })

    def _add_sid_pref(lst: list[str], sid_s: str) -> None:
        if not sid_s or sid_s in lst:
            return
        aname = agent_names.get(sid_s, sid_s).lower()
        # Preserve chronological first-discoverer order; keep non-Root agents ahead of Root Agent.
        if "root agent" in aname or aname == "root":
            lst.append(sid_s)
            return
        for idx_l, existing_sid in enumerate(lst):
            ex_nm = agent_names.get(existing_sid, existing_sid).lower()
            if "root agent" in ex_nm or ex_nm == "root":
                lst.insert(idx_l, sid_s)
                return
        lst.append(sid_s)

    if adb.is_file():
        conn = None
        try:
            conn = _sq_ds.connect(f"file:{adb}?mode=ro", uri=True, timeout=2.5)
            call_cmds: dict[str, tuple[str, str]] = {}
            for sid, mdata in conn.execute("SELECT session_id, message_data FROM agent_messages ORDER BY id ASC"):
                if not isinstance(mdata, str) or not mdata:
                    continue
                sid_s = str(sid or "")
                if sid_s not in info["by_sid"]:
                    info["by_sid"][sid_s] = {
                        "commands": [],
                        "validator_outputs": [],
                        "accepted_flags": [],
                        "all_flags": [],
                        "finish": None,
                    }
                rec = info["by_sid"][sid_s]
                try:
                    obj = json.loads(mdata)
                except Exception:
                    continue
                if not isinstance(obj, dict):
                    continue

                mtype = obj.get("type")
                mname = obj.get("name")
                if mname == "exec_command":
                    args_raw = obj.get("arguments")
                    cmd_str = ""
                    if isinstance(args_raw, str):
                        try:
                            ad = json.loads(args_raw)
                            cmd_str = str(ad.get("cmd") or ad.get("command") or "") if isinstance(ad, dict) else args_raw
                        except Exception:
                            cmd_str = args_raw
                    elif isinstance(args_raw, dict):
                        cmd_str = str(args_raw.get("cmd") or args_raw.get("command") or "")
                    cmd_clean = cmd_str.strip()
                    if cmd_clean:
                        rec["commands"].append(cmd_clean[:1800])
                        if len(rec["commands"]) > 24:
                            rec["commands"] = rec["commands"][:4] + rec["commands"][-20:]
                        cid = str(obj.get("call_id") or "")
                        if cid:
                            call_cmds[cid] = (sid_s, cmd_clean)
                        cmd_labs = list(dict.fromkeys(m.group(1).upper() for m in _URL_LAB_CODE_RX.finditer(cmd_clean)))
                        for um in _URL_IN_TEXT_RX.finditer(cmd_clean):
                            u = um.group(0).rstrip(".,;)`'\"\\")
                            lm = _URL_LAB_CODE_RX.search(u)
                            if lm and "/api/student/flags/validate" not in u and "/_instance/" not in u:
                                info["lab_urls"].setdefault(lm.group(1).upper(), u)
                        if len(cmd_labs) == 1:
                            lb = cmd_labs[0]
                            clst = info["cmds_by_lab"].setdefault(lb, [])
                            cs_trunc = cmd_clean[:1800]
                            if cs_trunc not in clst:
                                clst.append(cs_trunc)
                                if len(clst) > 16:
                                    info["cmds_by_lab"][lb] = clst[-16:]
                        if "/api/student/flags/validate" not in cmd_clean and "/validator" not in cmd_clean:
                            for c_fl in _extract_real_flags(cmd_clean):
                                if c_fl not in server_first_flags:
                                    cmd_invented_flags.add(c_fl)
                elif mname in ("agent_finish", "finish"):
                    args_raw = obj.get("arguments")
                    ad = {}
                    if isinstance(args_raw, str):
                        try:
                            ad = json.loads(args_raw)
                        except Exception:
                            ad = {"result_summary": args_raw}
                    elif isinstance(args_raw, dict):
                        ad = args_raw
                    if isinstance(ad, dict):
                        rec["finish"] = ad
                        fin_clean = _strip_inherited_context(json.dumps(ad))
                        fin_flags = _extract_real_flags(fin_clean)
                        for fl in fin_flags:
                            if fl not in rec["all_flags"]:
                                rec["all_flags"].append(fl)
                        info["finishes"].append({
                            "session_id": sid_s,
                            "agent_name": agent_names.get(sid_s, sid_s),
                            "finish": ad,
                            "flags": fin_flags,
                        })
                elif mtype == "function_call_output":
                    out_raw = obj.get("output")
                    out_txt = out_raw if isinstance(out_raw, str) else json.dumps(out_raw or "")
                    if not out_txt:
                        continue
                    out_clean = _strip_inherited_context(out_txt)
                    for tm in _HTML_LAB_TITLE_RX.finditer(out_clean):
                        t_lab = tm.group(1).upper()
                        t_val = re.sub(r"\s+", " ", tm.group(2)).strip()
                        if t_val:
                            info["lab_titles"].setdefault(t_lab, t_val)
                    cid = str(obj.get("call_id") or "")
                    _, pcmd = call_cmds.get(cid, (sid_s, ""))

                    # 1. Structured validator JSON responses (`valid`, `status`, `exercise_id`/`challenge_id`)
                    for jm in _VALIDATOR_JSON_RX.finditer(out_clean):
                        jtxt = jm.group(0)
                        try:
                            jobj = json.loads(jtxt)
                        except Exception:
                            continue
                        if not isinstance(jobj, dict):
                            continue
                        ex_id = str(jobj.get("exercise_id") or jobj.get("challenge_id") or "").upper()
                        st = str(jobj.get("status") or "").strip().lower()
                        verdict_s = str(jobj.get("verdict") or "")
                        is_valid = bool(jobj.get("valid") is True) or (
                            "VALID FLAG" in verdict_s.upper() and "INVALID" not in verdict_s.upper()
                        )
                        is_diff_ws = (st == "different_workspace_flag")
                        is_rejected = (jobj.get("valid") is False and not is_diff_ws)
                        if not (is_valid or is_diff_ws or is_rejected):
                            continue
                        near = out_clean[max(0, jm.start() - 220):min(len(out_clean), jm.end() + 120)]
                        fls_near = _extract_real_flags(near)
                        fls_cmd = _extract_real_flags(pcmd)
                        cands = fls_near if len(fls_near) == 1 else (fls_cmd if len(fls_cmd) == 1 else [])
                        for fl in cands:
                            frec = _get_flag_rec(fl)
                            if is_valid:
                                frec["accepted"] = True
                                if ex_id.startswith("LAB-"):
                                    frec["labs"][ex_id] = frec["labs"].get(ex_id, 0) + 100
                                if fl not in rec["accepted_flags"]:
                                    rec["accepted_flags"].append(fl)
                                _add_sid_pref(frec["sids"], sid_s)
                                if pcmd and pcmd[:1800] not in frec["cmds"]:
                                    frec["cmds"].append(pcmd[:1800])
                                if jtxt[:1200] not in frec["val_outputs"]:
                                    frec["val_outputs"].append(jtxt[:1200])
                                if jtxt[:1200] not in rec["validator_outputs"]:
                                    rec["validator_outputs"].append(jtxt[:1200])
                            elif is_diff_ws:
                                frec["diff_ws"] = True
                                if ex_id.startswith("LAB-"):
                                    frec["labs"][ex_id] = frec["labs"].get(ex_id, 0) + 80
                                _add_sid_pref(frec["sids"], sid_s)
                                if pcmd and pcmd[:1800] not in frec["cmds"]:
                                    frec["cmds"].append(pcmd[:1800])
                                if jtxt[:1200] not in frec["val_outputs"]:
                                    frec["val_outputs"].append(jtxt[:1200])
                            elif is_rejected:
                                frec["rejected"] = True

                    # 2. Direct server/tool outputs revealing genuine flags (excluding echoed guesses & rejected lines)
                    cmd_url_labs = list(dict.fromkeys(m.group(1).upper() for m in _URL_LAB_CODE_RX.finditer(pcmd)))
                    out_flags = _extract_real_flags(out_clean)
                    for fl in out_flags:
                        if fl not in rec["all_flags"]:
                            rec["all_flags"].append(fl)
                    is_val_ok_txt = bool(_VALIDATOR_OK_RX.search(out_clean)) and not bool(_VALIDATOR_FAIL_RX.search(out_clean))
                    if is_val_ok_txt:
                        snip_ok = out_clean.strip()[:1200]
                        if snip_ok and snip_ok not in rec["validator_outputs"]:
                            rec["validator_outputs"].append(snip_ok)
                            if len(rec["validator_outputs"]) > 6:
                                rec["validator_outputs"] = rec["validator_outputs"][-6:]
                        pair_flags = _extract_real_flags(f"{pcmd}\n{out_clean}")
                        if len(pair_flags) == 1:
                            fl0 = pair_flags[0]
                            frec = _get_flag_rec(fl0)
                            frec["accepted"] = True
                            if fl0 not in rec["accepted_flags"]:
                                rec["accepted_flags"].append(fl0)
                            _add_sid_pref(frec["sids"], sid_s)
                            if len(cmd_url_labs) == 1:
                                frec["labs"][cmd_url_labs[0]] = frec["labs"].get(cmd_url_labs[0], 0) + 100
                            if pcmd and pcmd[:1800] not in frec["cmds"]:
                                frec["cmds"].append(pcmd[:1800])
                            if snip_ok and snip_ok not in frec["val_outputs"]:
                                frec["val_outputs"].append(snip_ok)

                    for fm in _REAL_FLAG_RX.finditer(out_clean):
                        fl = fm.group(0).strip()
                        if not _extract_real_flags(fl):
                            continue
                        win = out_clean[max(0, fm.start() - 60):min(len(out_clean), fm.end() + 280)]
                        after_win = out_clean[fm.end():min(len(out_clean), fm.end() + 280)]
                        other_in_after = [m2.group(0).strip() for m2 in _REAL_FLAG_RX.finditer(after_win) if m2.group(0).strip() != fl]
                        rej_slice = after_win[:after_win.find(other_in_after[0])] if other_in_after else after_win
                        if re.search(
                            r'(?:invalid_format|invalid_flag|INVALID\s+FLAG|"valid"\s*:\s*false)',
                            f"{out_clean[max(0, fm.start() - 60):fm.end()]}{rej_slice}",
                            re.IGNORECASE,
                        ) and "different_workspace_flag" not in win:
                            _get_flag_rec(fl)["rejected"] = True
                            continue
                        if fl in pcmd or fl in cmd_invented_flags:
                            continue
                        server_first_flags.add(fl)
                        frec = _get_flag_rec(fl)
                        frec["server_seen"] = True
                        _add_sid_pref(frec["sids"], sid_s)
                        if pcmd and pcmd[:1800] not in frec["cmds"]:
                            frec["cmds"].insert(0, pcmd[:1800])
                            if len(frec["cmds"]) > 8:
                                frec["cmds"] = frec["cmds"][:8]
                        snip = out_clean[max(0, fm.start() - 160):min(len(out_clean), fm.end() + 180)].strip()
                        if snip and snip not in frec["snips"] and len(frec["snips"]) < 3:
                            frec["snips"].append(snip)
                        if snip and snip not in rec["validator_outputs"] and len(rec["validator_outputs"]) < 4:
                            rec["validator_outputs"].append(snip)
                        before = _WORKER_LAB_LABEL_RX.sub(" ", out_clean[max(0, fm.start() - 350):fm.start()])
                        near_url_labs = [m.group(1).upper() for m in _URL_LAB_CODE_RX.finditer(before)]
                        near_txt_labs = [m.group(1).upper() for m in _LAB_CODE_RX.finditer(before)]
                        if near_url_labs:
                            lb = near_url_labs[-1]
                            frec["labs"][lb] = frec["labs"].get(lb, 0) + 55
                        elif len(cmd_url_labs) == 1:
                            lb = cmd_url_labs[0]
                            frec["labs"][lb] = frec["labs"].get(lb, 0) + 60
                        elif near_txt_labs:
                            lb = near_txt_labs[-1]
                            frec["labs"][lb] = frec["labs"].get(lb, 0) + 35
                        else:
                            t_labs = list(dict.fromkeys(m.group(1).upper() for m in _URL_LAB_CODE_RX.finditer(tasks_map.get(sid_s, ""))))
                            if len(t_labs) == 1:
                                lb = t_labs[0]
                                frec["labs"][lb] = frec["labs"].get(lb, 0) + 25

            for sid_s in info["by_sid"]:
                aname = agent_names.get(sid_s, sid_s)
                t_labs = list(dict.fromkeys(m.group(1).upper() for m in _URL_LAB_CODE_RX.finditer(tasks_map.get(sid_s, ""))))
                lab = t_labs[0] if len(t_labs) == 1 else _extract_lab_code(aname)
                if lab:
                    info["by_lab"].setdefault(lab, sid_s)
        except Exception:
            pass
        finally:
            if conn is not None:
                try:
                    conn.close()
                except Exception:
                    pass

    # Fold `.state/coverage.json` single-flag + single-lab entries into flag_intel
    cov_path = state_dir / "coverage.json"
    if cov_path.is_file():
        try:
            cov_obj = json.loads(cov_path.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(cov_obj, dict):
                for cv in cov_obj.values():
                    if not isinstance(cv, dict):
                        continue
                    surf = str(cv.get("surface") or "")
                    evid = str(cv.get("evidence") or "")
                    combined = f"{surf} {evid}"
                    fls = _extract_real_flags(combined)
                    lbs = list(dict.fromkeys(m.group(1).upper() for m in _LAB_CODE_RX.finditer(_WORKER_LAB_LABEL_RX.sub(" ", combined))))
                    for um in _URL_IN_TEXT_RX.finditer(surf):
                        u = um.group(0).rstrip(".,;)`'\"\\")
                        lm = _URL_LAB_CODE_RX.search(u)
                        if lm:
                            info["lab_urls"].setdefault(lm.group(1).upper(), u)
                    if len(fls) == 1 and len(lbs) == 1:
                        frec = _get_flag_rec(fls[0])
                        frec["server_seen"] = True
                        frec["labs"][lbs[0]] = frec["labs"].get(lbs[0], 0) + 90
                        c_aid = str(cv.get("agent_id") or "").strip()
                        if c_aid:
                            _add_sid_pref(frec["sids"], c_aid)
        except Exception:
            pass

    # Build unambiguous theme -> LAB-XXX map and resolve remaining unmapped genuine flags
    theme_to_labs: dict[str, set[str]] = {}
    for fl, frec in info["flag_intel"].items():
        if frec["labs"]:
            th = _extract_flag_theme(fl)
            if th:
                top_lb = max(frec["labs"].items(), key=lambda kv: kv[1])[0]
                theme_to_labs.setdefault(th, set()).add(top_lb)

    rejected_or_invented: set[str] = set()
    for c_fl in cmd_invented_flags:
        fi_c = info["flag_intel"].get(c_fl) or {}
        if not fi_c.get("accepted") and not fi_c.get("diff_ws"):
            rejected_or_invented.add(c_fl)

    for fl, frec in list(info["flag_intel"].items()):
        if frec["rejected"] and not frec["accepted"] and not frec["diff_ws"]:
            rejected_or_invented.add(fl)
        is_genuine = bool(
            fl not in rejected_or_invented
            and (frec["accepted"] or frec["diff_ws"] or (frec["server_seen"] and not frec["rejected"]))
        )
        if not is_genuine:
            del info["flag_intel"][fl]
            continue
        if not frec["labs"]:
            th = _extract_flag_theme(fl)
            if th and len(theme_to_labs.get(th, set())) == 1:
                only_lb = next(iter(theme_to_labs[th]))
                frec["labs"][only_lb] = 20
        if frec["labs"]:
            frec["best_lab"] = max(frec["labs"].items(), key=lambda kv: kv[1])[0]

    info["rejected_or_invented_flags"] = rejected_or_invented
    return info


def _build_rich_markdown_sections(
    *,
    target_url: str = "",
    cwe: str = "",
    cvss: str = "",
    severity: str = "",
    summary_text: str = "",
    impact_text: str = "",
    tech_analysis: str = "",
    poc_steps: str = "",
    poc_script: str = "",
    remediation: str = "",
    findings_list: list[str] | None = None,
    exec_commands: list[str] | None = None,
    evidence_text: str = "",
    validator_outputs: list[str] | None = None,
) -> tuple[str, str, list[str], list[str], str]:
    """Assemble structured (description, methodology, observations, commands, supporting_output)."""
    meta_bits: list[str] = []
    if target_url:
        meta_bits.append(f"**Target URL:** `{target_url}`")
    if severity:
        meta_bits.append(f"**Severity:** `{severity.upper()}`")
    if cwe:
        meta_bits.append(f"**CWE:** `{cwe}`")
    if cvss:
        meta_bits.append(f"**CVSS:** `{cvss}`")

    desc_parts: list[str] = []
    if meta_bits:
        desc_parts.append(" | ".join(meta_bits))
    if summary_text.strip():
        desc_parts.append(summary_text.strip())
    if impact_text.strip():
        desc_parts.append(f"**Impact:** {impact_text.strip()}")
    description = "\n\n".join(desc_parts) if desc_parts else "NOT_RECORDED"

    meth_parts: list[str] = []
    if tech_analysis.strip():
        meth_parts.append(f"### Root Cause & Technical Analysis\n{tech_analysis.strip()}")
    if poc_steps.strip():
        meth_parts.append(f"### Step-by-Step Flag Recovery Procedure\n{poc_steps.strip()}")
    if remediation.strip():
        meth_parts.append(f"### Remediation\n{remediation.strip()}")
    methodology = "\n\n".join(meth_parts) if meth_parts else "Native Hybrid STRIX recorded analysis"

    obs: list[str] = []
    if target_url:
        obs.append(f"Target endpoint tested: `{target_url}`")
    for fli in (findings_list or [])[:8]:
        s = str(fli).strip()
        if s and s not in obs:
            obs.append(s[:500])
    if evidence_text.strip():
        first_ev = re.sub(r"\s+", " ", evidence_text.strip())[:500]
        if first_ev and first_ev not in obs:
            obs.append(first_ev)

    cmds: list[str] = []
    if poc_script.strip():
        cmds.append("# PoC Exploit Script\n" + poc_script.strip()[:4500])
    if exec_commands:
        # Prefer exploitation/validation commands first, bounded for readability
        ranked = [c for c in exec_commands if any(k in c.lower() for k in ("exploit", "validate", "flag", "curl", "payload", "post"))]
        pick = (ranked[-6:] if ranked else exec_commands[-5:])
        for c in pick:
            cs = str(c).strip()
            if cs and cs not in cmds:
                cmds.append(cs[:1600])

    supp_parts: list[str] = []
    if evidence_text.strip():
        supp_parts.append("=== Recorded Evidence ===\n" + evidence_text.strip()[:3500])
    for vo in (validator_outputs or [])[-3:]:
        if vo.strip() and vo.strip() not in evidence_text:
            supp_parts.append("=== Live Tool / Validator Output ===\n" + vo.strip()[:1800])
    supporting_output = "\n\n".join(supp_parts)[:8000]
    return description, methodology, obs, cmds, supporting_output


_ENTERPRISE_ROOT_NAMES = frozenset({
    "enterprise_evidence",
    "enterprise_reports",
    "ALL_FINDINGS_COMBINED.html",
    "ALL_FINDINGS_COMBINED.md",
    "ALL_FINDINGS_COMBINED.pdf",
    ".all_findings_combined.sig.json",
    "Enterprise_Vulnerability_Findings_Report.md",
    "Enterprise_Vulnerability_Findings_Report.pdf",
    "Enterprise_Vulnerability_Findings_Report.html",
    "STRIX_ENTERPRISE_VAPT_MASTER.xlsx",
    "STRIX_NEXUS_DASHBOARD.html",
    "LIVE_VERIFICATION_QUEUE.json",
    "scope_manifest.json",
    "COMPLIANCE_AND_RISK_MATRIX.md",
    "ENTERPRISE_ASSESSMENT_SUMMARY.md",
    "ENTERPRISE_DASHBOARD.html",
    "PURPLE_TEAM_DEFENSE_AND_DETECTION.md",
    "README_SUMMARY.md",
    "VULNERABILITIES_REPORT.xlsx",
    "AGENT_COMMUNICATION_AND_INTELLIGENCE.md",
    "raw_state",
    "runs",
})
_ENTERPRISE_COMBINED_RX = re.compile(r"-(?:ctf|web|app|ios)\.(?:html|md|pdf)$", re.IGNORECASE)
_NOTES_ROOT_NAMES = frozenset({
    "NOTES.md",
    "TODOS.md",
    "THREAT_MODEL.md",
    "penetration_test_report.md",
})
_LOG_ROOT_NAMES = frozenset({
    "vulnerabilities.json",
    "vulnerabilities.csv",
    "coverage.json",
    "findings.sarif",
    "run.json",
    "strix.log",
})


def _move_merge_into(src: Path, dst: Path) -> None:
    """Safely move a file or merge a directory into `dst` without symlink traversal."""
    if src.is_symlink():
        return
    dst.parent.mkdir(parents=True, exist_ok=True)
    if src.is_dir():
        if not dst.exists():
            shutil.move(str(src), str(dst))
            return
        if dst.is_dir() and not dst.is_symlink():
            for child in list(src.iterdir()):
                _move_merge_into(child, dst / child.name)
            try:
                src.rmdir()
            except OSError:
                pass
        return
    if dst.exists():
        if dst.is_file() and not dst.is_symlink():
            try:
                os.replace(str(src), str(dst))
            except OSError:
                shutil.copy2(str(src), str(dst))
                src.unlink(missing_ok=True)
        return
    shutil.move(str(src), str(dst))


def _sweep_root_clutter_into_grouped_folders(session_dir: Path) -> int:
    """Move any loose root Enterprise exports, raw notes, or logs into clean grouped subfolders."""
    moved = 0
    if not session_dir.is_dir() or session_dir.is_symlink():
        return 0
    allowed_dirs = {
        "01_Summary_Reports",
        "02_Challenge_Writeups",
        "03_Notes_And_Raw_Findings",
        "04_Enterprise_Audit_Exports",
        "evidence",
        "Evidence",
        "Logs",
    }
    s_root = session_dir.resolve()
    for item in list(session_dir.iterdir()):
        if item.name in allowed_dirs or item.is_symlink():
            continue
        if item.name == ".sync.lock" and item.is_file():
            try:
                item.unlink(missing_ok=True)
                moved += 1
            except OSError:
                pass
            continue
        target_parent: Path | None = None
        target_name = item.name
        if item.name in _ENTERPRISE_ROOT_NAMES or _ENTERPRISE_COMBINED_RX.search(item.name):
            target_parent = session_dir / "04_Enterprise_Audit_Exports"
        elif item.name in _NOTES_ROOT_NAMES:
            target_parent = session_dir / "03_Notes_And_Raw_Findings"
        elif item.name == "vulnerabilities" and item.is_dir():
            target_parent = session_dir / "03_Notes_And_Raw_Findings"
            target_name = "raw_vulnerabilities"
        elif item.name in _LOG_ROOT_NAMES and item.is_file():
            target_parent = session_dir / "Logs"
        if target_parent is None:
            continue
        dst = target_parent / target_name
        try:
            target_parent.mkdir(parents=True, exist_ok=True)
            if s_root not in target_parent.resolve().parents and target_parent.resolve() != s_root:
                continue
            _move_merge_into(item, dst)
            moved += 1
        except Exception:
            continue
    return moved


def _sync_ctf_session_from_native_run(
    session_name: str,
    runs_dir: Path,
    baseline: set[str],
    resume_run: str = "",
    *,
    quiet_poll: bool = False,
) -> dict[str, Any]:
    """
    Wire native `strix_runs/` findings, completed worker `agent_finish` results,
    exploits/PoCs, validator receipts, coverage, notes, reports & logs directly into
    `CTFSessionDocumentationManager` under `<Desktop>/Strix_Hybrid-CTF_V1/<SESSION_NAME>/`.
    Strictly read-only on `run_dir`; never fabricates contributor identities, commands, or flags.
    """
    from ctf.session_documentation import CTFSessionDocumentationManager

    desk_override = os.environ.get("STRIX_CTF_DESKTOP_DIR", "").strip() or None
    mgr = CTFSessionDocumentationManager(desktop_dir=desk_override)
    sess_meta = mgr.create_or_resume_session(session_name, grouped_layout=True, quiet_poll=quiet_poll)
    session_dir = Path(str(sess_meta["session_dir"]))

    logs_dir = session_dir / "Logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    lock_path = logs_dir / ".sync.lock"
    legacy_lock = session_dir / ".sync.lock"
    if legacy_lock.is_file() and not legacy_lock.is_symlink():
        try:
            legacy_lock.unlink(missing_ok=True)
        except OSError:
            pass
    lock_fd = os.open(str(lock_path), os.O_WRONLY | os.O_CREAT, 0o600)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX)
        return _sync_ctf_session_from_native_run_locked(
            mgr=mgr,
            session_name=session_name,
            session_dir=session_dir,
            runs_dir=runs_dir,
            baseline=baseline,
            resume_run=resume_run,
        )
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        except Exception:
            pass
        os.close(lock_fd)


def _sync_ctf_session_from_native_run_locked(
    *,
    mgr: Any,
    session_name: str,
    session_dir: Path,
    runs_dir: Path,
    baseline: set[str],
    resume_run: str = "",
) -> dict[str, Any]:
    run_dir: Path | None = None
    if resume_run:
        cand_exact = runs_dir / resume_run
        cand_path = Path(resume_run)
        if cand_exact.is_dir():
            run_dir = cand_exact
        elif cand_path.is_dir():
            run_dir = cand_path
    if run_dir is None:
        search_dirs: list[Path] = [runs_dir]
        ctf_home_env = os.environ.get("STRIX_CTF_HOME") or os.environ.get("STRIX_HOME") or ""
        if ctf_home_env and "/.strix" not in ctf_home_env:
            alt_rd = Path(ctf_home_env) / "strix_runs"
            try:
                if alt_rd.is_dir() and alt_rd.resolve() != runs_dir.resolve():
                    search_dirs.append(alt_rd)
            except Exception:
                pass
        cands: list[Path] = []
        for s_rd in search_dirs:
            if not s_rd.is_dir():
                continue
            for d in s_rd.iterdir():
                if not d.is_dir():
                    continue
                try:
                    d_res = str(d.resolve())
                except Exception:
                    d_res = str(d)
                if d.name in baseline or d_res in baseline:
                    continue
                cands.append(d)
        if cands:
            cands.sort(key=lambda p: p.stat().st_mtime, reverse=True)
            run_dir = cands[0]

    if run_dir is None:
        mgr.export_session_reports(session_name)
        return {"ok": True, "session_name": session_name, "recorded": 0, "run_dir": ""}

    # Record authoritative run_name -> session_name binding so `sctf -r <run_name>` auto-resumes this session
    try:
        from ctf.session_documentation import record_run_session_binding
        record_run_session_binding(run_dir.name, session_name)
    except Exception:
        pass

    # Mirror readable logs, run artifacts & generated markdown summaries into grouped subfolders
    logs_dir = session_dir / "Logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    for log_fn in ("run.json", "coverage.json", "findings.sarif", "strix.log", "vulnerabilities.json", "vulnerabilities.csv"):
        src_lf = run_dir / log_fn
        if src_lf.is_file():
            copy_if_changed(src_lf, logs_dir / log_fn)

    notes_dir = session_dir / "03_Notes_And_Raw_Findings"
    state_dir = run_dir / ".state"
    if state_dir.is_dir():
        notes_dir.mkdir(parents=True, exist_ok=True)
        try:
            render_threat_models_md(state_dir, notes_dir / "THREAT_MODEL.md")
            render_notes_md(state_dir, notes_dir / "NOTES.md")
            render_todos_md(state_dir, notes_dir / "TODOS.md")
        except Exception:
            pass

    src_pt_report = run_dir / "penetration_test_report.md"
    if src_pt_report.is_file():
        notes_dir.mkdir(parents=True, exist_ok=True)
        copy_if_changed(src_pt_report, notes_dir / "penetration_test_report.md")

    src_vulns_dir = run_dir / "vulnerabilities"
    if src_vulns_dir.is_dir():
        dst_vulns_dir = notes_dir / "raw_vulnerabilities"
        dst_vulns_dir.mkdir(parents=True, exist_ok=True)
        for vmd in sorted(src_vulns_dir.glob("*.md")):
            copy_if_changed(vmd, dst_vulns_dir / vmd.name)

    _sweep_root_clutter_into_grouped_folders(session_dir)

    # Read run.json session token usage & primary model (read-only, including llm_usage fallback & TOKEN_USAGE.json)
    run_total_tokens = 0
    run_model_label = ""
    run_json_path = run_dir / "run.json"
    if run_json_path.is_file():
        try:
            rj_obj = json.loads(run_json_path.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(rj_obj, dict):
                lu = rj_obj.get("llm_usage") or {}
                if isinstance(lu, dict):
                    run_total_tokens = int(lu.get("total_tokens") or 0)
                    run_model_label = str(lu.get("model") or lu.get("active_model") or "").strip()
                if not run_model_label:
                    run_model_label = str(rj_obj.get("model") or rj_obj.get("active_model") or "").strip()
        except Exception:
            pass
    if not run_model_label:
        tu_p = session_dir / "TOKEN_USAGE.json"
        if tu_p.is_file():
            try:
                tu_obj = json.loads(tu_p.read_text(encoding="utf-8", errors="ignore"))
                if isinstance(tu_obj, dict):
                    run_model_label = str(tu_obj.get("active_model") or tu_obj.get("model") or "").strip()
            except Exception:
                pass

    # Read complete agent name & task metadata from `.state/agents.json`
    agent_names: dict[str, str] = {}
    agent_tasks: dict[str, str] = {}
    agent_skills: dict[str, list[str]] = {}
    aj = state_dir / "agents.json"
    if aj.is_file():
        try:
            aj_obj = json.loads(aj.read_text(encoding="utf-8", errors="ignore"))
            for aid, nm in (aj_obj.get("names") or {}).items():
                if nm:
                    agent_names[str(aid)] = str(nm).strip()
            for aid, meta in (aj_obj.get("metadata") or {}).items():
                if not isinstance(meta, dict):
                    continue
                if meta.get("name") and str(aid) not in agent_names:
                    agent_names[str(aid)] = str(meta["name"]).strip()
                if meta.get("task"):
                    agent_tasks[str(aid)] = str(meta["task"]).strip()
                if isinstance(meta.get("skills"), list):
                    agent_skills[str(aid)] = [str(s) for s in meta["skills"] if str(s).strip()]
        except Exception:
            pass

    # Read per-agent & per-flag exec_command history, validator outputs & agent_finish records (read-only SQLite URI)
    db_tel = _read_agents_db_telemetry(state_dir, agent_names, agent_tasks)
    by_sid = db_tel["by_sid"]
    by_lab = db_tel["by_lab"]
    lab_titles: dict[str, str] = db_tel["lab_titles"]
    lab_urls: dict[str, str] = db_tel["lab_urls"]
    flag_intel: dict[str, dict[str, Any]] = db_tel["flag_intel"]
    cmds_by_lab: dict[str, list[str]] = db_tel["cmds_by_lab"]
    rejected_or_invented: set[str] = set(db_tel.get("rejected_or_invented_flags") or set())

    def _agent_assigned_lab(agent_nm: str, sid_k: str = "") -> str:
        if sid_k:
            t_txt = agent_tasks.get(sid_k, "")
            if t_txt:
                t_labs = list(dict.fromkeys(m.group(1).upper() for m in _URL_LAB_CODE_RX.finditer(t_txt)))
                if len(t_labs) == 1:
                    return t_labs[0]
        nm_l = str(agent_nm or "").lower()
        if "worker" in nm_l or nm_l.startswith("lab-"):
            return _extract_lab_code(agent_nm)
        return ""

    def _flag_rank(fl: str, accepted: bool = False, diff_ws: bool = False) -> int:
        if not fl:
            return 0
        fi = flag_intel.get(fl) or {}
        if accepted or fi.get("accepted"):
            return 3
        if diff_ws or fi.get("diff_ws"):
            return 2
        return 1

    def _flag_allowed_for_lab(fl: str, lab_code: str) -> bool:
        if not fl:
            return False
        if fl in rejected_or_invented:
            return False
        fi = flag_intel.get(fl)
        if not fi:
            return True
        if not lab_code:
            return True
        bl = str(fi.get("best_lab") or "")
        return bl in ("", lab_code.upper())

    def _resolve_best_agent_for_flag(fl: str, default_contrib: str, lab_code: str = "", default_sid: str = "") -> str:
        fi = flag_intel.get(fl) or {}
        sids = list(fi.get("sids") or [])
        lab_u = lab_code.upper() if lab_code else ""
        # 1. Exact lab-assigned solver present in sids
        if lab_u:
            for s_id in sids:
                nm = agent_names.get(s_id, "").strip()
                if nm and _agent_assigned_lab(nm, s_id) == lab_u:
                    return nm
            # 2. Exact lab-assigned default_contrib or by_lab[lab_u] if present in sids
            if default_contrib and _agent_assigned_lab(default_contrib, default_sid) == lab_u:
                return default_contrib
            bl_sid = by_lab.get(lab_u, "")
            if bl_sid and bl_sid in sids and agent_names.get(bl_sid, "").strip():
                return agent_names[bl_sid].strip()
        # 3. First chronological domain specialist (not Root Agent and not a mismatched Worker-LAB-YYY)
        for s_id in sids:
            nm = agent_names.get(s_id, "").strip()
            if not nm or nm.lower() in ("root agent", "root"):
                continue
            asgn = _agent_assigned_lab(nm, s_id)
            if not asgn or (lab_u and asgn == lab_u):
                return nm
        # 4. Non-mismatched default_contrib
        if default_contrib and default_contrib != "RecordedNativeAgent" and default_contrib.lower() not in ("root agent", "root"):
            if not lab_u or _agent_assigned_lab(default_contrib, default_sid) in ("", lab_u):
                return default_contrib
        # 5. Fallback: prefer non-Root agent in sids unassigned/matching lab, then default_contrib, then first non-Root in sids (never fabricate Worker-LAB-XXX)
        for s_id in sids:
            nm = agent_names.get(s_id, "").strip()
            if not nm or nm.lower() in ("root agent", "root"):
                continue
            asgn = _agent_assigned_lab(nm, s_id)
            if lab_u and asgn and asgn != lab_u:
                continue
            return nm
        if default_contrib and (not lab_u or _agent_assigned_lab(default_contrib, default_sid) in ("", lab_u)):
            return default_contrib
        for s_id in sids:
            nm = agent_names.get(s_id, "").strip()
            if nm and nm.lower() not in ("root agent", "root"):
                return nm
        return default_contrib or "RecordedNativeAgent"

    def _scoped_commands_for_challenge(lab_code: str, cand_flag: str, sid_match: str, extra_cmds: list[str] | None = None) -> list[str]:
        pool: list[str] = []
        seen_c: set[str] = set()
        fi = flag_intel.get(cand_flag) or {}
        for c in list(fi.get("cmds") or []) + list(cmds_by_lab.get(lab_code, []) if lab_code else []) + list(extra_cmds or []):
            cs = str(c or "").strip()
            if not cs or cs in seen_c:
                continue
            # Reject commands that explicitly embed a different or dummy CTF{...} token
            c_flags = list(dict.fromkeys(m.group(0).strip() for m in _REAL_FLAG_RX.finditer(cs)))
            if c_flags and any((not cand_flag) or f != cand_flag for f in c_flags):
                continue
            if lab_code:
                c_labs = list(dict.fromkeys(m.group(1).upper() for m in _URL_LAB_CODE_RX.finditer(cs)))
                if c_labs and lab_code.upper() not in c_labs:
                    continue
            seen_c.add(cs)
            pool.append(cs[:1800])
        if not pool and sid_match and sid_match in by_sid:
            # Only fall back to full agent command history when the agent is dedicated to a single lab
            t_labs = list(dict.fromkeys(m.group(1).upper() for m in _URL_LAB_CODE_RX.finditer(agent_tasks.get(sid_match, ""))))
            s_aname = agent_names.get(sid_match, "").lower()
            is_single_lab = (len(t_labs) == 1 and (not lab_code or t_labs[0] == lab_code.upper())) or (
                lab_code and _extract_lab_code(s_aname) == lab_code.upper() and "agent" not in s_aname.replace("worker", "")
            )
            if is_single_lab:
                for c in list(by_sid[sid_match].get("commands") or []):
                    cs = str(c or "").strip()
                    if not cs or cs in seen_c:
                        continue
                    c_flags = list(dict.fromkeys(m.group(0).strip() for m in _REAL_FLAG_RX.finditer(cs)))
                    if c_flags and any((not cand_flag) or f != cand_flag for f in c_flags):
                        continue
                    seen_c.add(cs)
                    pool.append(cs[:1800])
        non_noise = [c for c in pool if not _is_noisy_workspace_cmd(c)]
        chosen = non_noise if non_noise else pool
        return chosen[-10:]

    def _clean_lab_title(lab_code: str, raw_title: str) -> str:
        t = str(raw_title or "").strip()
        if lab_code:
            official = lab_titles.get(lab_code.upper(), "").strip()
            generic = (not t) or t.lower().startswith(("recovered flag", "recorded finding", "untitled", "sarif recorded"))
            m_lead = re.match(r"^(LAB-\d{3,4})\s*[:\-]\s*(.+)$", t, re.IGNORECASE)
            if m_lead and m_lead.group(1).upper() != lab_code.upper():
                t = m_lead.group(2).strip()
            if generic and official:
                return f"{lab_code.upper()}: {official}"[:160]
            if official and len(t) < 12:
                return f"{lab_code.upper()}: {official}"[:160]
            if lab_code.upper() not in t.upper():
                t = f"{lab_code.upper()}: {t or official}"[:160]
        return (t or f"Recovered Flag — {lab_code}")[:160]

    def _resolve_target_url_for_lab(lab_code: str, raw_url: str) -> str:
        u = str(raw_url or "").strip()
        if lab_code:
            lu = lab_urls.get(lab_code.upper(), "")
            if u:
                um = _URL_LAB_CODE_RX.search(u)
                if um and um.group(1).upper() != lab_code.upper() and lu:
                    return lu
                if um:
                    return u
            if lu:
                return lu
        return u

    def _best_sid_for_lab_flag(lab_code: str, cand_flag: str, fallback_sid: str = "") -> str:
        fi = flag_intel.get(cand_flag) or {}
        sids = list(fi.get("sids") or [])
        lab_u = lab_code.upper() if lab_code else ""
        if lab_u:
            for s_id in sids:
                nm = agent_names.get(s_id, "").strip()
                if nm and _agent_assigned_lab(nm, s_id) == lab_u:
                    return s_id
            for s_id in sids:
                nm = agent_names.get(s_id, "").strip()
                if nm and nm.lower() not in ("root agent", "root") and _agent_assigned_lab(nm, s_id) in ("", lab_u):
                    return s_id
        if sids:
            return sids[0]
        if fallback_sid and fallback_sid in by_sid:
            return fallback_sid
        return by_lab.get(lab_code, "") if lab_code else ""

    def _build_val_outputs_for_flag(cand_flag: str, extra_outputs: list[str] | None = None) -> list[str]:
        fi = flag_intel.get(cand_flag) or {}
        out: list[str] = []
        for x in list(fi.get("val_outputs") or []) + list(fi.get("snips") or []) + list(extra_outputs or []):
            xs = str(x or "").strip()
            if not xs or xs in out:
                continue
            x_flags = _extract_real_flags(xs)
            if x_flags and cand_flag and any(f != cand_flag for f in x_flags):
                xs = _filter_other_flags_from_text(xs, cand_flag)
            if xs and xs not in out:
                out.append(xs[:1800])
        return out[-6:]

    # Build unified, deduplicated finding dictionary keyed by canonical challenge key
    merged: dict[str, dict[str, Any]] = {}
    seen_title_keys: set[str] = set()
    seen_flags: set[str] = set()

    def _register_candidate(rec: dict[str, Any]) -> None:
        ckey = rec["canonical_key"]
        tkey = _normalize_title_key(rec["title"])
        fl = rec["candidate_flag"]
        new_rank = _flag_rank(fl, bool(rec.get("flag_accepted")), bool(rec.get("flag_diff_ws")))
        if ckey in merged:
            prev = merged[ckey]
            prev_fl = prev["candidate_flag"]
            prev_rank = _flag_rank(prev_fl, bool(prev.get("flag_accepted")), bool(prev.get("flag_diff_ws")))
            upgraded_flag = bool(fl and (not prev_fl or new_rank > prev_rank))
            if upgraded_flag:
                prev["candidate_flag"] = fl
                prev["flag_accepted"] = bool(rec.get("flag_accepted"))
                prev["flag_diff_ws"] = bool(rec.get("flag_diff_ws"))
                prev["validator_receipt"] = rec.get("validator_receipt")
                prev["submission_status"] = "accepted" if prev["flag_accepted"] else "unsubmitted"
                if rec["exec_commands"]:
                    prev["exec_commands"] = rec["exec_commands"]
                if rec["validator_outputs"]:
                    prev["validator_outputs"] = rec["validator_outputs"]
                if rec["contributor_id"] and rec["contributor_id"] != "RecordedNativeAgent":
                    prev["contributor_id"] = rec["contributor_id"]
                if rec.get("target_url"):
                    prev["target_url"] = rec["target_url"]
                if rec.get("limitations"):
                    prev["limitations"] = rec["limitations"]
            elif fl == prev_fl:
                if rec.get("flag_accepted"):
                    prev["flag_accepted"] = True
                    prev["validator_receipt"] = prev.get("validator_receipt") or rec.get("validator_receipt")
                    prev["submission_status"] = "accepted"
                if rec.get("flag_diff_ws"):
                    prev["flag_diff_ws"] = True
                if len(rec["exec_commands"]) > len(prev["exec_commands"]):
                    prev["exec_commands"] = rec["exec_commands"]
                if len(rec["validator_outputs"]) > len(prev["validator_outputs"]):
                    prev["validator_outputs"] = rec["validator_outputs"]
                if rec.get("evidence_text") and rec["evidence_text"] not in prev["evidence_text"]:
                    prev["evidence_text"] = (prev["evidence_text"] + "\n\n" + rec["evidence_text"]).strip()
            if not prev["target_url"] and rec["target_url"]:
                prev["target_url"] = rec["target_url"]
            if not prev["cwe"] and rec["cwe"]:
                prev["cwe"] = rec["cwe"]
            if not prev["cvss"] and rec["cvss"]:
                prev["cvss"] = rec["cvss"]
            if not prev["poc_script"] and rec["poc_script"]:
                prev["poc_script"] = rec["poc_script"]
            if not prev["tech_analysis"] and rec["tech_analysis"]:
                prev["tech_analysis"] = rec["tech_analysis"]
            if not prev["poc_steps"] and rec["poc_steps"]:
                prev["poc_steps"] = rec["poc_steps"]
            if not prev["remediation"] and rec["remediation"]:
                prev["remediation"] = rec["remediation"]
            if not prev["summary_text"] and rec["summary_text"]:
                prev["summary_text"] = rec["summary_text"]
            for t in rec["tools_used"]:
                if t not in prev["tools_used"]:
                    prev["tools_used"].append(t)
            for f_item in rec["findings_list"]:
                if f_item not in prev["findings_list"]:
                    prev["findings_list"].append(f_item)
            if rec.get("contributor_id") and rec["contributor_id"] not in prev.setdefault("contributing_agents", [prev["contributor_id"]]):
                if rec["contributor_id"] != "RecordedNativeAgent":
                    prev["contributing_agents"].append(rec["contributor_id"])
            if prev["contributor_id"] == "RecordedNativeAgent" and rec["contributor_id"] != "RecordedNativeAgent":
                prev["contributor_id"] = rec["contributor_id"]
            if prev["title"].lower().startswith(("recovered flag", "recorded finding", "sarif recorded")) and rec["title"] and not rec["title"].lower().startswith(("recovered flag", "recorded finding")):
                prev["title"] = rec["title"]
            if prev["candidate_flag"]:
                seen_flags.add(prev["candidate_flag"])
            return

        merged[ckey] = rec
        if tkey:
            seen_title_keys.add(tkey)
        if fl:
            seen_flags.add(fl)

    def _partition_flags_by_target(flags: list[str], default_lab: str) -> list[tuple[str, str]]:
        """Group flags by their authoritative LAB-XXX (or standalone FLAG-<theme> when non-LAB)."""
        if not flags:
            return [(default_lab, "")]
        by_target: dict[str, str] = {}
        order: list[str] = []
        for fl in flags:
            fi = flag_intel.get(fl) or {}
            t_lab = str(fi.get("best_lab") or "")
            if not t_lab:
                if default_lab and len(flags) == 1:
                    t_lab = default_lab
                else:
                    t_lab = ""
            key_lbl = t_lab if t_lab else f"__FLAG__:{fl}"
            if key_lbl not in by_target:
                by_target[key_lbl] = fl
                order.append(key_lbl)
            else:
                prev_f = by_target[key_lbl]
                if _flag_rank(fl) > _flag_rank(prev_f):
                    by_target[key_lbl] = fl
        out_pairs: list[tuple[str, str]] = []
        for kl in order:
            out_pairs.append(("" if kl.startswith("__FLAG__:") else kl, by_target[kl]))
        return out_pairs

    def _flag_sort_tuple(chal_id: str) -> tuple[int, int, str]:
        m = re.match(r"^LAB-(\d+)$", str(chal_id or ""), re.IGNORECASE)
        if m:
            return (0, int(m.group(1)), str(chal_id).upper())
        return (1, 0, str(chal_id))

    # Source A: Structured vulnerabilities.json (split per resolved LAB-XXX / standalone flag!)
    vulns: list[dict[str, Any]] = []
    vp = run_dir / "vulnerabilities.json"
    if vp.is_file():
        try:
            raw = json.loads(vp.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(raw, list):
                vulns = [v for v in raw if isinstance(v, dict)]
            elif isinstance(raw, dict):
                vulns = [v for v in (raw.get("vulnerabilities") or []) if isinstance(v, dict)]
        except Exception:
            pass

    for idx, v in enumerate(vulns, 1):
        native_id = str(v.get("id") or v.get("finding_id") or f"run-finding-{idx}")
        title = str(v.get("title") or v.get("name") or f"Recorded Finding {idx}").strip()
        aid = str(v.get("agent_id") or "").strip()
        target_u = str(v.get("target") or v.get("endpoint") or "").strip()
        base_contrib = str(
            v.get("contributor_id")
            or v.get("agent_name")
            or agent_names.get(aid, "")
            or "RecordedNativeAgent"
        ).strip()
        ev_text = _strip_inherited_context(str(v.get("supporting_output") or v.get("evidence") or v.get("poc") or "").strip())
        summary_txt = _strip_inherited_context(str(v.get("description") or v.get("summary") or "").strip())
        poc_script = _strip_inherited_context(str(v.get("poc_script_code") or "").strip())
        poc_steps = _strip_inherited_context(str(v.get("poc_description") or "").strip())
        tech_txt = _strip_inherited_context(str(v.get("technical_analysis") or "").strip())
        impact_txt = _strip_inherited_context(str(v.get("impact") or "").strip())
        remed_txt = _strip_inherited_context(str(v.get("remediation_steps") or "").strip())
        cwe_s = str(v.get("cwe") or "").strip()
        cvss_s = str(v.get("cvss") or v.get("cvss_score") or "").strip()
        sev_s = str(v.get("severity") or "").strip()

        default_lab = _extract_authoritative_lab_code(
            target_url=target_u,
            task_text=agent_tasks.get(aid, ""),
            title=title,
            body_text=f"{summary_txt}\n{ev_text}\n{poc_script}",
            chal_id=str(v.get("challenge_id") or native_id),
            agent_name=base_contrib,
        )
        raw_flag = str(v.get("candidate_flag") or v.get("flag") or "").strip()
        flags_from_v = _extract_real_flags(f"{raw_flag}\n{title}\n{summary_txt}\n{ev_text}\n{poc_script}")
        if not v.get("expected_flag_sha256") and not v.get("fixture_proof"):
            flags_from_v = [f for f in flags_from_v if f not in rejected_or_invented]
        pairs = _partition_flags_by_target(flags_from_v, default_lab)
        for p_lab, cand_flag in pairs:
            eff_lab = p_lab
            if not cand_flag and eff_lab:
                # Only attach flag from flag_intel if it genuinely belongs to eff_lab
                best_for_lab = [
                    (fl_k, fi_v) for fl_k, fi_v in flag_intel.items() if fi_v.get("best_lab") == eff_lab
                ]
                if best_for_lab:
                    best_for_lab.sort(key=lambda kv: (_flag_rank(kv[0]), len(kv[1].get("cmds") or [])), reverse=True)
                    cand_flag = best_for_lab[0][0]
            if cand_flag and eff_lab and not _flag_allowed_for_lab(cand_flag, eff_lab):
                cand_flag = ""
            fi = flag_intel.get(cand_flag) or {}
            sid_match = _best_sid_for_lab_flag(eff_lab, cand_flag, aid)
            contrib = _resolve_best_agent_for_flag(cand_flag, base_contrib, eff_lab, aid) if cand_flag else base_contrib
            val_ok_ev = bool(_VALIDATOR_OK_RX.search(ev_text)) and not bool(_VALIDATOR_FAIL_RX.search(ev_text)) and (cand_flag in ev_text if cand_flag else False)
            flag_accepted = bool(cand_flag and (fi.get("accepted") or val_ok_ev))
            flag_diff_ws = bool(cand_flag and not flag_accepted and fi.get("diff_ws"))
            v_receipt = None
            if isinstance(v.get("platform_receipt"), dict) and flag_accepted:
                v_receipt = v["platform_receipt"]
            elif flag_accepted:
                v_receipt = {"accepted": True, "validator": "LIVE_TARGET_FLAG_VALIDATOR", "evidence": "VALID FLAG — Original"}
            exec_cmds = _scoped_commands_for_challenge(eff_lab, cand_flag, sid_match, list(v.get("commands_recorded") or []))
            tools = [str(t) for t in (v.get("tools_used") or []) if str(t).strip()]
            for ti in _infer_tools_from_text(poc_script, "\n".join(exec_cmds)):
                if ti not in tools:
                    tools.append(ti)
            theme = _extract_flag_theme(cand_flag)
            chal_id = eff_lab or (f"FLAG-{_sanitize_chal_id_token(theme, 'item')[:48]}" if cand_flag else _sanitize_chal_id_token(str(v.get("challenge_id") or native_id)))
            ckey = f"LAB:{eff_lab}" if eff_lab else (f"FLAG:{cand_flag}" if cand_flag else _canonical_finding_key(chal_id, title, contrib, target_u, ""))
            clean_title = _clean_lab_title(eff_lab, title) if eff_lab else title
            eff_url = _resolve_target_url_for_lab(eff_lab, target_u) or _extract_target_url(summary_txt, poc_script, "\n".join(exec_cmds))
            lim_s = str(v.get("limitations") or "").strip()
            if flag_diff_ws and not lim_s:
                lim_s = "Flag confirmed authentic by platform validator (status=different_workspace_flag — submitted without original workspace cookie)."
            _register_candidate({
                "canonical_key": ckey,
                "sort_key": _flag_sort_tuple(chal_id),
                "challenge_id": chal_id,
                "title": clean_title,
                "category": str(v.get("category") or v.get("type") or "web").strip(),
                "contributor_id": contrib,
                "contributing_agents": [contrib],
                "target_url": eff_url,
                "cwe": cwe_s,
                "cvss": cvss_s,
                "severity": sev_s,
                "summary_text": summary_txt,
                "impact_text": impact_txt,
                "tech_analysis": tech_txt,
                "poc_steps": poc_steps,
                "poc_script": poc_script,
                "remediation": remed_txt,
                "findings_list": [str(x) for x in (v.get("observations") or []) if str(x).strip()],
                "exec_commands": exec_cmds,
                "evidence_text": ev_text,
                "validator_outputs": _build_val_outputs_for_flag(cand_flag),
                "tools_used": tools,
                "local_artifacts": [str(a) for a in (v.get("local_artifacts") or []) if str(a).strip()],
                "candidate_flag": cand_flag,
                "flag_accepted": flag_accepted,
                "flag_diff_ws": flag_diff_ws,
                "validator_receipt": v_receipt,
                "verifier_id": str(v.get("verifier_id") or "AG-12-Verifier"),
                "expected_flag_sha256": str(v.get("expected_flag_sha256") or ""),
                "fixture_proof": v.get("fixture_proof") if isinstance(v.get("fixture_proof"), dict) else None,
                "limitations": lim_s,
                "submission_status": str(v.get("submission_status") or ("accepted" if flag_accepted else "unsubmitted")),
                "provenance_source": f"native_run:{run_dir.name}:{native_id}",
                "kb_references": [str(r) for r in (v.get("kb_references") or []) if str(r).strip()],
                "model_used": str(v.get("model_used") or run_model_label or ""),
                "tokens_used": int(v.get("tokens_used") or 0),
            })

    # Source B: Completed worker `agent_finish` records split cleanly per distinct LAB-XXX / flag!
    for fin_entry in db_tel["finishes"]:
        sid_s = fin_entry["session_id"]
        base_contrib = fin_entry["agent_name"]
        fin_obj = fin_entry["finish"]
        res_sum = _strip_inherited_context(str(fin_obj.get("result_summary") or "").strip())
        f_list = [_strip_inherited_context(str(x).strip()) for x in (fin_obj.get("findings") or []) if str(x).strip()]
        recs_list = [_strip_inherited_context(str(x).strip()) for x in (fin_obj.get("final_recommendations") or []) if str(x).strip()]
        task_txt = _strip_inherited_context(agent_tasks.get(sid_s, ""))
        worker_default_lab = _extract_authoritative_lab_code(
            target_url=_extract_target_url(task_txt),
            task_text=task_txt,
            agent_name=base_contrib,
        )
        fin_flags = [f for f in (fin_entry["flags"] or []) if f not in rejected_or_invented]
        if not fin_flags:
            continue
        pairs = _partition_flags_by_target(fin_flags, worker_default_lab)
        for p_lab, cand_flag in pairs:
            if not cand_flag:
                continue
            # Also try local line-level LAB-XXX lookup inside summary/findings when flag_intel had no lab
            eff_lab = p_lab
            if not eff_lab:
                hit_lines = _extract_matching_lines(f"{res_sum}\n" + "\n".join(f_list), keep_flag=cand_flag)
                l_m = _LAB_CODE_RX.search(_WORKER_LAB_LABEL_RX.sub(" ", hit_lines))
                if l_m:
                    eff_lab = l_m.group(1).upper()
            if eff_lab and not _flag_allowed_for_lab(cand_flag, eff_lab):
                continue
            fi = flag_intel.get(cand_flag) or {}
            sid_match = _best_sid_for_lab_flag(eff_lab, cand_flag, sid_s)
            contrib = _resolve_best_agent_for_flag(cand_flag, base_contrib, eff_lab, sid_s)
            match_lines = _extract_matching_lines(f"{res_sum}\n" + "\n".join(f_list), keep_flag=cand_flag, allowed_lab=eff_lab)
            single_lab_finish = (len(pairs) == 1 and (not worker_default_lab or worker_default_lab == eff_lab))
            local_title_src = ""
            for fl_item in f_list:
                if (eff_lab and eff_lab in fl_item.upper()) or cand_flag in fl_item:
                    local_title_src = fl_item.split(" — flag")[0].split(" - flag")[0].strip()[:150]
                    break
            if not local_title_src and single_lab_finish and f_list:
                local_title_src = f_list[0].split(" — flag")[0].split(" - flag")[0].strip()[:150]
            if not local_title_src and match_lines:
                local_title_src = match_lines.splitlines()[0].split(" — flag")[0].strip()[:150]
            if not local_title_src and single_lab_finish and res_sum:
                local_title_src = res_sum.splitlines()[0].split(". ")[0].strip()[:150]
            title = _clean_lab_title(eff_lab, local_title_src) if eff_lab else (local_title_src or f"Recovered Flag — {contrib}")
            flag_accepted = bool(fi.get("accepted"))
            flag_diff_ws = bool(not flag_accepted and fi.get("diff_ws"))
            v_receipt = (
                {"accepted": True, "validator": "LIVE_TARGET_FLAG_VALIDATOR", "evidence": "VALID FLAG — Original"}
                if flag_accepted
                else None
            )
            exec_cmds = _scoped_commands_for_challenge(eff_lab, cand_flag, sid_match)
            tools = _infer_tools_from_text("\n".join(exec_cmds), match_lines if not single_lab_finish else res_sum)
            cwe_m = re.search(r"\bCWE-\d{2,4}\b", match_lines or (res_sum if single_lab_finish else ""), re.IGNORECASE)
            cwe_s = cwe_m.group(0).upper() if cwe_m else ""
            theme = _extract_flag_theme(cand_flag)
            chal_id = eff_lab or f"FLAG-{_sanitize_chal_id_token(theme, 'item')[:48]}"
            ckey = f"LAB:{eff_lab}" if eff_lab else f"FLAG:{cand_flag}"
            eff_url = _resolve_target_url_for_lab(eff_lab, _extract_target_url(match_lines or (f"{task_txt}\n{res_sum}" if single_lab_finish else "")))
            sum_body = res_sum if single_lab_finish else (match_lines or f"Recovered flag `{cand_flag}` during {contrib} assessment.")
            ev_body = res_sum if single_lab_finish else (match_lines or sum_body)
            lim_s = "; ".join(str(x) for x in (fin_obj.get("open_items") or []) if str(x).strip()) if single_lab_finish else ""
            if flag_diff_ws and "different_workspace_flag" not in lim_s:
                lim_s = (lim_s + " | " if lim_s else "") + "Flag confirmed authentic by platform validator (status=different_workspace_flag)."
            _register_candidate({
                "canonical_key": ckey,
                "sort_key": _flag_sort_tuple(chal_id),
                "challenge_id": chal_id,
                "title": title,
                "category": "web",
                "contributor_id": contrib,
                "contributing_agents": [contrib],
                "target_url": eff_url,
                "cwe": cwe_s,
                "cvss": "",
                "severity": "",
                "summary_text": (f"{task_txt}\n\n{sum_body}".strip() if (single_lab_finish and task_txt and task_txt[:60] not in sum_body) else sum_body),
                "impact_text": "",
                "tech_analysis": ev_body,
                "poc_steps": ("\n".join(f"- {x}" for x in (f_list + recs_list)) if single_lab_finish and (f_list or recs_list) else match_lines),
                "poc_script": "",
                "remediation": "\n".join(f"- {x}" for x in recs_list) if (single_lab_finish and recs_list) else "",
                "findings_list": f_list if single_lab_finish else ([match_lines] if match_lines else []),
                "exec_commands": exec_cmds,
                "evidence_text": ev_body,
                "validator_outputs": _build_val_outputs_for_flag(cand_flag),
                "tools_used": tools,
                "local_artifacts": [],
                "candidate_flag": cand_flag,
                "flag_accepted": flag_accepted,
                "flag_diff_ws": flag_diff_ws,
                "validator_receipt": v_receipt,
                "verifier_id": "AG-12-Verifier",
                "expected_flag_sha256": "",
                "fixture_proof": None,
                "limitations": lim_s,
                "submission_status": "accepted" if flag_accepted else "unsubmitted",
                "provenance_source": f"native_finish:{run_dir.name}:{sid_s}",
                "kb_references": list(agent_skills.get(sid_match) or [])[:6],
                "model_used": run_model_label,
                "tokens_used": 0,
            })

    # Helper to split raw vulnerability markdown into distinct sections (avoids triplication & heading injection)
    def _split_vuln_md_sections(md_body: str) -> tuple[str, str, str]:
        sec_desc: list[str] = []
        sec_tech: list[str] = []
        sec_ev: list[str] = []
        cur = sec_desc
        for ln in md_body.splitlines():
            s = ln.strip()
            if s.startswith("## ") or s.startswith("# "):
                h_low = s.lstrip("#").strip().lower()
                if any(k in h_low for k in ("evidence", "proof of concept", "poc", "reproduction", "output", "request")):
                    cur = sec_ev
                elif any(k in h_low for k in ("analysis", "methodology", "root cause", "technical", "counterevidence")):
                    cur = sec_tech
                else:
                    cur = sec_desc
                continue
            cur.append(ln)
        d_txt = "\n".join(sec_desc).strip() or md_body[:1200]
        t_txt = "\n".join(sec_tech).strip()
        e_txt = "\n".join(sec_ev).strip()
        return d_txt[:1800], t_txt[:2600], e_txt[:3600]

    # Source C: Individual vulnerabilities/*.md reports split cleanly by LAB-XXX / flag
    if src_vulns_dir.is_dir():
        for vmd in sorted(src_vulns_dir.glob("*.md")):
            stem = vmd.stem
            body = _strip_inherited_context(vmd.read_text(encoding="utf-8", errors="ignore").strip())
            if not body:
                continue
            title_line = body.splitlines()[0].lstrip("#").strip() if body.splitlines() else stem
            default_lab = _extract_authoritative_lab_code(target_url=_extract_target_url(body), title=title_line, body_text=body)
            vmd_flags = [f for f in _extract_real_flags(body) if f not in rejected_or_invented]
            parsed_desc, parsed_tech, parsed_ev = _split_vuln_md_sections(body)
            raw_copy_p = notes_dir / "raw_vulnerabilities" / vmd.name
            art_list = [str(raw_copy_p)] if raw_copy_p.is_file() else [str(vmd)]
            for p_lab, cand_flag in _partition_flags_by_target(vmd_flags, default_lab):
                eff_lab = p_lab
                if cand_flag and eff_lab and not _flag_allowed_for_lab(cand_flag, eff_lab):
                    continue
                theme = _extract_flag_theme(cand_flag)
                chal_id = eff_lab or (f"FLAG-{_sanitize_chal_id_token(theme, 'item')[:48]}" if cand_flag else _sanitize_chal_id_token(stem))
                ckey = f"LAB:{eff_lab}" if eff_lab else (f"FLAG:{cand_flag}" if cand_flag else _canonical_finding_key(chal_id, title_line, "", _extract_target_url(body), ""))
                fi = flag_intel.get(cand_flag) or {}
                sid_match = _best_sid_for_lab_flag(eff_lab, cand_flag)
                contrib = _resolve_best_agent_for_flag(cand_flag, "RecordedNativeAgent", eff_lab)
                flag_accepted = bool(cand_flag and (fi.get("accepted") or (_VALIDATOR_OK_RX.search(body) and not _VALIDATOR_FAIL_RX.search(body))))
                flag_diff_ws = bool(cand_flag and not flag_accepted and fi.get("diff_ws"))
                exec_cmds = _scoped_commands_for_challenge(eff_lab, cand_flag, sid_match)
                _register_candidate({
                    "canonical_key": ckey,
                    "sort_key": _flag_sort_tuple(chal_id),
                    "challenge_id": chal_id,
                    "title": _clean_lab_title(eff_lab, title_line) if eff_lab else (title_line[:160] or stem),
                    "category": "web",
                    "contributor_id": contrib,
                    "contributing_agents": [contrib],
                    "target_url": _resolve_target_url_for_lab(eff_lab, _extract_target_url(body)),
                    "cwe": "",
                    "cvss": "",
                    "severity": "",
                    "summary_text": parsed_desc,
                    "impact_text": "",
                    "tech_analysis": parsed_tech,
                    "poc_steps": "",
                    "poc_script": "",
                    "remediation": "",
                    "findings_list": [],
                    "exec_commands": exec_cmds,
                    "evidence_text": parsed_ev,
                    "validator_outputs": _build_val_outputs_for_flag(cand_flag),
                    "tools_used": _infer_tools_from_text(body, "\n".join(exec_cmds)),
                    "local_artifacts": art_list,
                    "candidate_flag": cand_flag,
                    "flag_accepted": flag_accepted,
                    "flag_diff_ws": flag_diff_ws,
                    "validator_receipt": {"accepted": True, "validator": "LIVE_TARGET_FLAG_VALIDATOR", "evidence": "VALID FLAG — Original"} if flag_accepted else None,
                    "verifier_id": "AG-12-Verifier",
                    "expected_flag_sha256": "",
                    "fixture_proof": None,
                    "limitations": "Flag confirmed authentic by platform validator (status=different_workspace_flag)." if flag_diff_ws else "",
                    "submission_status": "accepted" if flag_accepted else "unsubmitted",
                    "provenance_source": f"native_run:{run_dir.name}:{stem}",
                    "kb_references": [],
                    "model_used": run_model_label,
                    "tokens_used": 0,
                })

    # Source D: findings.sarif results (skip strix-coverage/* duplicates; resolve LAB-XXX from locations!)
    sarif_p = run_dir / "findings.sarif"
    if sarif_p.is_file():
        try:
            sarif_obj = json.loads(sarif_p.read_text(encoding="utf-8", errors="ignore"))
            s_idx = 0
            for s_run in (sarif_obj.get("runs") or []) if isinstance(sarif_obj, dict) else []:
                if not isinstance(s_run, dict):
                    continue
                for res in s_run.get("results") or []:
                    if not isinstance(res, dict):
                        continue
                    s_idx += 1
                    rule_id = str(res.get("ruleId") or f"sarif-{s_idx}").strip()
                    if rule_id.lower().startswith("strix-coverage/"):
                        continue
                    msg_txt = _strip_inherited_context(str((res.get("message") or {}).get("text") or "").strip())
                    loc_uris: list[str] = []
                    for loc in res.get("locations") or []:
                        if isinstance(loc, dict):
                            uri_v = str(((loc.get("physicalLocation") or {}).get("artifactLocation") or {}).get("uri") or "").strip()
                            if uri_v:
                                loc_uris.append(uri_v)
                    loc_blob = " ".join(loc_uris)
                    s_title = (msg_txt.splitlines()[0] if msg_txt else rule_id)[:160]
                    lab_code = _extract_authoritative_lab_code(
                        target_url=_extract_target_url(loc_blob, msg_txt),
                        title=s_title,
                        body_text=f"{loc_blob}\n{msg_txt}",
                    )
                    s_flags = [f for f in _extract_real_flags(f"{rule_id}\n{msg_txt}") if f not in rejected_or_invented]
                    # Skip generic unflagged CWE-* SARIF entries that lack any resolved LAB-XXX ID
                    if not lab_code and not s_flags and re.match(r"^CWE-\d+$", rule_id, re.IGNORECASE):
                        continue
                    for p_lab, cand_flag in _partition_flags_by_target(s_flags, lab_code):
                        eff_lab = p_lab or lab_code
                        if not eff_lab and not cand_flag:
                            tkey = _normalize_title_key(s_title)
                            if tkey and tkey in seen_title_keys:
                                continue
                        theme = _extract_flag_theme(cand_flag)
                        chal_id = eff_lab or (
                            f"FLAG-{_sanitize_chal_id_token(theme, 'item')[:48]}"
                            if cand_flag
                            else _sanitize_chal_id_token(rule_id, f"sarif-{s_idx}")
                        )
                        ckey = f"LAB:{eff_lab}" if eff_lab else (f"FLAG:{cand_flag}" if cand_flag else _canonical_finding_key(chal_id, s_title, "", _extract_target_url(loc_blob, msg_txt), ""))
                        fi = flag_intel.get(cand_flag) or {}
                        contrib = _resolve_best_agent_for_flag(cand_flag, "RecordedNativeAgent", eff_lab) if cand_flag else "RecordedNativeAgent"
                        flag_accepted = bool(cand_flag and fi.get("accepted"))
                        flag_diff_ws = bool(cand_flag and not flag_accepted and fi.get("diff_ws"))
                        _register_candidate({
                            "canonical_key": ckey,
                            "sort_key": _flag_sort_tuple(chal_id),
                            "challenge_id": chal_id,
                            "title": _clean_lab_title(eff_lab, s_title) if eff_lab else s_title,
                            "category": "web",
                            "contributor_id": contrib,
                            "contributing_agents": [contrib],
                            "target_url": _resolve_target_url_for_lab(eff_lab, _extract_target_url(loc_blob, msg_txt)),
                            "cwe": rule_id if rule_id.upper().startswith("CWE-") else "",
                            "cvss": "",
                            "severity": "",
                            "summary_text": msg_txt[:1500] or "SARIF recorded finding",
                            "impact_text": "",
                            "tech_analysis": msg_txt[:2500],
                            "poc_steps": "",
                            "poc_script": "",
                            "remediation": "",
                            "findings_list": [],
                            "exec_commands": _scoped_commands_for_challenge(eff_lab, cand_flag, _best_sid_for_lab_flag(eff_lab, cand_flag)),
                            "evidence_text": msg_txt[:3000],
                            "validator_outputs": _build_val_outputs_for_flag(cand_flag),
                            "tools_used": _infer_tools_from_text(msg_txt),
                            "local_artifacts": [],
                            "candidate_flag": cand_flag,
                            "flag_accepted": flag_accepted,
                            "flag_diff_ws": flag_diff_ws,
                            "validator_receipt": {"accepted": True, "validator": "LIVE_TARGET_FLAG_VALIDATOR", "evidence": "VALID FLAG — Original"} if flag_accepted else None,
                            "verifier_id": "AG-12-Verifier",
                            "expected_flag_sha256": "",
                            "fixture_proof": None,
                            "limitations": "Flag confirmed authentic by platform validator (status=different_workspace_flag)." if flag_diff_ws else "",
                            "submission_status": "accepted" if flag_accepted else "unsubmitted",
                            "provenance_source": f"native_sarif:{run_dir.name}:{_sanitize_chal_id_token(rule_id)}:{s_idx}",
                            "kb_references": [],
                            "model_used": run_model_label,
                            "tokens_used": 0,
                        })
        except Exception:
            pass

    # Source E: Flag-bearing notes in `.state/notes.json` (iterate ALL flags, extract only matching lines!)
    notes_p = state_dir / "notes.json"
    if notes_p.is_file():
        try:
            notes_obj = json.loads(notes_p.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(notes_obj, dict):
                for nid, note in notes_obj.items():
                    if not isinstance(note, dict):
                        continue
                    ntitle = _strip_inherited_context(str(note.get("title") or nid).strip())
                    ncontent = _strip_inherited_context(str(note.get("content") or "").strip())
                    n_flags = [f for f in _extract_real_flags(f"{ntitle}\n{ncontent}") if f not in rejected_or_invented]
                    if not n_flags:
                        continue
                    base_contrib = str(note.get("agent_name") or "RecordedNativeAgent").strip()
                    for cand_flag in n_flags:
                        fi = flag_intel.get(cand_flag) or {}
                        # Reject flags that were tested and explicitly rejected (not in flag_intel) when not in server output
                        if not fi:
                            line_hits = _extract_matching_lines(ncontent, keep_flag=cand_flag)
                        else:
                            line_hits = _extract_matching_lines(ncontent, keep_flag=cand_flag, allowed_lab=fi.get("best_lab", ""))
                        eff_lab = str(fi.get("best_lab") or "")
                        if not eff_lab:
                            lm = _LAB_CODE_RX.search(_WORKER_LAB_LABEL_RX.sub(" ", line_hits))
                            if lm:
                                eff_lab = lm.group(1).upper()
                        theme = _extract_flag_theme(cand_flag)
                        chal_id = eff_lab or f"FLAG-{_sanitize_chal_id_token(theme, 'item')[:48]}"
                        ckey = f"LAB:{eff_lab}" if eff_lab else f"FLAG:{cand_flag}"
                        contrib = _resolve_best_agent_for_flag(cand_flag, base_contrib, eff_lab)
                        sid_match = _best_sid_for_lab_flag(eff_lab, cand_flag)
                        flag_accepted = bool(fi.get("accepted"))
                        flag_diff_ws = bool(not flag_accepted and fi.get("diff_ws"))
                        exec_cmds = _scoped_commands_for_challenge(eff_lab, cand_flag, sid_match)
                        note_snippet = line_hits or f"Flag `{cand_flag}` recorded in note `{ntitle[:80]}`."
                        _register_candidate({
                            "canonical_key": ckey,
                            "sort_key": _flag_sort_tuple(chal_id),
                            "challenge_id": chal_id,
                            "title": _clean_lab_title(eff_lab, note_snippet.splitlines()[0][:120]) if eff_lab else ntitle[:160],
                            "category": str(note.get("category") or "web").strip(),
                            "contributor_id": contrib,
                            "contributing_agents": [contrib],
                            "target_url": _resolve_target_url_for_lab(eff_lab, _extract_target_url(note_snippet)),
                            "cwe": "",
                            "cvss": "",
                            "severity": "",
                            "summary_text": note_snippet[:1500],
                            "impact_text": "",
                            "tech_analysis": note_snippet[:2500],
                            "poc_steps": "",
                            "poc_script": "",
                            "remediation": "",
                            "findings_list": [note_snippet[:500]],
                            "exec_commands": exec_cmds,
                            "evidence_text": note_snippet[:3000],
                            "validator_outputs": _build_val_outputs_for_flag(cand_flag),
                            "tools_used": _infer_tools_from_text(note_snippet, "\n".join(exec_cmds)),
                            "local_artifacts": [],
                            "candidate_flag": cand_flag,
                            "flag_accepted": flag_accepted,
                            "flag_diff_ws": flag_diff_ws,
                            "validator_receipt": {"accepted": True, "validator": "LIVE_TARGET_FLAG_VALIDATOR", "evidence": "VALID FLAG — Original"} if flag_accepted else None,
                            "verifier_id": "AG-12-Verifier",
                            "expected_flag_sha256": "",
                            "fixture_proof": None,
                            "limitations": "Flag confirmed authentic by platform validator (status=different_workspace_flag)." if flag_diff_ws else "",
                            "submission_status": "accepted" if flag_accepted else "unsubmitted",
                            "provenance_source": f"native_note:{run_dir.name}:{_sanitize_chal_id_token(str(nid))}",
                            "kb_references": [],
                            "model_used": run_model_label,
                            "tokens_used": 0,
                        })
        except Exception:
            pass

    # Source F: `.state/coverage.json` (200+ lab coverage rows, including stopped specialist findings!)
    cov_path = state_dir / "coverage.json"
    if cov_path.is_file():
        try:
            cov_obj = json.loads(cov_path.read_text(encoding="utf-8", errors="ignore"))
            if isinstance(cov_obj, dict):
                for cid, cv in cov_obj.items():
                    if not isinstance(cv, dict):
                        continue
                    surf = _strip_inherited_context(str(cv.get("surface") or "").strip())
                    risk = _strip_inherited_context(str(cv.get("risk_area") or "").strip())
                    evid = _strip_inherited_context(str(cv.get("evidence") or "").strip())
                    c_aid = str(cv.get("agent_id") or "").strip()
                    base_contrib = str(cv.get("agent_name") or agent_names.get(c_aid, "") or "RecordedNativeAgent").strip()
                    cov_lab = _extract_authoritative_lab_code(target_url=surf, title=risk, body_text=f"{surf}\n{evid}")
                    cov_flags = [f for f in _extract_real_flags(f"{surf}\n{evid}") if f not in rejected_or_invented]
                    if not cov_lab and not cov_flags:
                        continue
                    for p_lab, cand_flag in _partition_flags_by_target(cov_flags, cov_lab):
                        eff_lab = p_lab or cov_lab
                        if not eff_lab and not cand_flag:
                            continue
                        if cand_flag and eff_lab and not _flag_allowed_for_lab(cand_flag, eff_lab):
                            cand_flag = ""
                        fi = flag_intel.get(cand_flag) or {}
                        contrib = _resolve_best_agent_for_flag(cand_flag, base_contrib, eff_lab, c_aid) if cand_flag else base_contrib
                        sid_match = _best_sid_for_lab_flag(eff_lab, cand_flag, c_aid)
                        flag_accepted = bool(cand_flag and fi.get("accepted"))
                        flag_diff_ws = bool(cand_flag and not flag_accepted and fi.get("diff_ws"))
                        cwe_m = re.search(r"\bCWE-\d{2,4}\b", f"{risk}\n{evid}", re.IGNORECASE)
                        theme = _extract_flag_theme(cand_flag)
                        chal_id = eff_lab or f"FLAG-{_sanitize_chal_id_token(theme, 'item')[:48]}"
                        ckey = f"LAB:{eff_lab}" if eff_lab else f"FLAG:{cand_flag}"
                        # Do not spawn extra unsolved rows if no flag and already tracked
                        if not cand_flag and ckey in merged:
                            continue
                        exec_cmds = _scoped_commands_for_challenge(eff_lab, cand_flag, sid_match)
                        cov_title = _clean_lab_title(eff_lab, risk) if eff_lab else (risk or f"Recovered Flag — {contrib}")
                        _register_candidate({
                            "canonical_key": ckey,
                            "sort_key": _flag_sort_tuple(chal_id),
                            "challenge_id": chal_id,
                            "title": cov_title,
                            "category": risk or "web",
                            "contributor_id": contrib,
                            "contributing_agents": [contrib],
                            "target_url": _resolve_target_url_for_lab(eff_lab, _extract_target_url(surf, evid)),
                            "cwe": cwe_m.group(0).upper() if cwe_m else "",
                            "cvss": "",
                            "severity": "",
                            "summary_text": f"Surface: {surf}\nRisk Area: {risk}\n\n{evid}".strip(),
                            "impact_text": "",
                            "tech_analysis": evid,
                            "poc_steps": "",
                            "poc_script": "",
                            "remediation": "",
                            "findings_list": [f"{risk}: {evid[:400]}" if risk else evid[:400]] if evid else [],
                            "exec_commands": exec_cmds,
                            "evidence_text": evid,
                            "validator_outputs": _build_val_outputs_for_flag(cand_flag),
                            "tools_used": _infer_tools_from_text(evid, "\n".join(exec_cmds)),
                            "local_artifacts": [],
                            "candidate_flag": cand_flag,
                            "flag_accepted": flag_accepted,
                            "flag_diff_ws": flag_diff_ws,
                            "validator_receipt": {"accepted": True, "validator": "LIVE_TARGET_FLAG_VALIDATOR", "evidence": "VALID FLAG — Original"} if flag_accepted else None,
                            "verifier_id": "AG-12-Verifier",
                            "expected_flag_sha256": "",
                            "fixture_proof": None,
                            "limitations": "Flag confirmed authentic by platform validator (status=different_workspace_flag)." if flag_diff_ws else "",
                            "submission_status": "accepted" if flag_accepted else "unsubmitted",
                            "provenance_source": f"native_coverage:{run_dir.name}:{_sanitize_chal_id_token(str(cid))}",
                            "kb_references": [],
                            "model_used": run_model_label,
                            "tokens_used": 0,
                        })
        except Exception:
            pass

    # Source G: Direct Verified & Server-Recovered Flag Telemetry (stopped multi-lab specialist agents!)
    best_by_lab_g: dict[str, tuple[tuple[int, int, int], str, dict[str, Any]]] = {}
    unmapped_g: list[tuple[str, dict[str, Any]]] = []
    for fl, fi in flag_intel.items():
        bl = str(fi.get("best_lab") or "")
        score = (_flag_rank(fl, bool(fi.get("accepted")), bool(fi.get("diff_ws"))), max((fi.get("labs") or {bl: 0}).values()) if fi.get("labs") else 0, len(fi.get("cmds") or []))
        if bl:
            if bl not in best_by_lab_g or score > best_by_lab_g[bl][0]:
                best_by_lab_g[bl] = (score, fl, fi)
        else:
            unmapped_g.append((fl, fi))

    # Avoid emitting unmapped Source G duplicate if same flag theme already solved under a LAB-XXX
    solved_themes_g = {_extract_flag_theme(fl) for _, (_, fl, _) in best_by_lab_g.items() if _extract_flag_theme(fl)}
    g_entries: list[tuple[str, str, dict[str, Any]]] = [
        (bl, fl, fi) for bl, (_, fl, fi) in sorted(best_by_lab_g.items())
    ]
    for fl, fi in unmapped_g:
        th = _extract_flag_theme(fl)
        if th and th in solved_themes_g:
            continue
        # Do not spawn a spurious FLAG-* entry from a single-lab worker's unmapped validator submission
        # when that worker's assigned LAB-XXX is already registered with its own recovered flag.
        fi_sids = [str(s) for s in (fi.get("sids") or []) if str(s).strip()]
        if (not fi.get("server_seen")) and fi_sids:
            all_bound_and_merged = True
            for s_id in fi_sids:
                asgn_lab = _agent_assigned_lab(agent_names.get(s_id, ""), s_id)
                if not asgn_lab or f"LAB:{asgn_lab}" not in merged:
                    all_bound_and_merged = False
                    break
            if all_bound_and_merged:
                continue
        g_entries.append(("", fl, fi))

    for eff_lab, cand_flag, fi in g_entries:
        sid_match = _best_sid_for_lab_flag(eff_lab, cand_flag, (fi.get("sids") or [""])[0])
        contrib = _resolve_best_agent_for_flag(cand_flag, agent_names.get(sid_match, "RecordedNativeAgent"), eff_lab)
        flag_accepted = bool(fi.get("accepted"))
        flag_diff_ws = bool(not flag_accepted and fi.get("diff_ws"))
        theme = _extract_flag_theme(cand_flag)
        chal_id = eff_lab or f"FLAG-{_sanitize_chal_id_token(theme, 'item')[:48]}"
        ckey = f"LAB:{eff_lab}" if eff_lab else f"FLAG:{cand_flag}"
        exec_cmds = _scoped_commands_for_challenge(eff_lab, cand_flag, sid_match)
        tools = _infer_tools_from_text("\n".join(exec_cmds), "\n".join(fi.get("snips") or []))
        snips_txt = "\n\n".join(fi.get("snips") or []).strip()
        val_outs = _build_val_outputs_for_flag(cand_flag)
        eff_url = _resolve_target_url_for_lab(eff_lab, _extract_target_url("\n".join(exec_cmds), snips_txt))
        title_txt = _clean_lab_title(eff_lab, "") if eff_lab else f"Recovered Flag: {theme or chal_id}"
        lim_s = "Flag confirmed authentic by platform validator (status=different_workspace_flag — submitted without original workspace cookie)." if flag_diff_ws else ""
        ev_txt = snips_txt or ("\n\n".join(val_outs) if val_outs else f"Observed flag `{cand_flag}` in agent `{contrib}` tool output.")
        _register_candidate({
            "canonical_key": ckey,
            "sort_key": _flag_sort_tuple(chal_id),
            "challenge_id": chal_id,
            "title": title_txt,
            "category": "web",
            "contributor_id": contrib,
            "contributing_agents": [contrib],
            "target_url": eff_url,
            "cwe": "",
            "cvss": "",
            "severity": "",
            "summary_text": f"Recovered flag `{cand_flag}` from `{eff_url or chal_id}` by `{contrib}`.",
            "impact_text": "",
            "tech_analysis": ev_txt[:2500],
            "poc_steps": "",
            "poc_script": "",
            "remediation": "",
            "findings_list": [f"Recovered flag `{cand_flag}` on `{eff_url or chal_id}` via `{contrib}`"],
            "exec_commands": exec_cmds,
            "evidence_text": ev_txt[:3500],
            "validator_outputs": val_outs,
            "tools_used": tools,
            "local_artifacts": [],
            "candidate_flag": cand_flag,
            "flag_accepted": flag_accepted,
            "flag_diff_ws": flag_diff_ws,
            "validator_receipt": {"accepted": True, "validator": "LIVE_TARGET_FLAG_VALIDATOR", "evidence": "VALID FLAG — Original"} if flag_accepted else None,
            "verifier_id": "AG-12-Verifier",
            "expected_flag_sha256": "",
            "fixture_proof": None,
            "limitations": lim_s,
            "submission_status": "accepted" if flag_accepted else "unsubmitted",
            "provenance_source": f"native_telemetry:{run_dir.name}:{sid_match or chal_id}",
            "kb_references": list(agent_skills.get(sid_match) or [])[:6],
            "model_used": run_model_label,
            "tokens_used": 0,
        })

    # Respect explicit STRIX_CTF_DISCLOSURE_MODE or locked session setting; local Desktop native runs default to plaintext
    manifest = mgr.get_session(session_name)
    env_disc = os.environ.get("STRIX_CTF_DISCLOSURE_MODE", "").strip().lower()
    if env_disc in ("masked", "redacted", "plaintext"):
        desired_disclosure = env_disc
    elif manifest.get("disclosure_mode_locked") and str(manifest.get("disclosure_mode") or "").strip().lower() in ("masked", "redacted", "plaintext"):
        desired_disclosure = str(manifest["disclosure_mode"]).strip().lower()
    else:
        desired_disclosure = "plaintext"
    migrated = False
    if int(manifest.get("native_sync_version") or 1) < 7 or manifest.get("layout_mode") != "grouped":
        old_chals = list(manifest.get("challenges") or [])
        only_native = all(
            str(ch.get("provenance_source") or "").startswith(
                ("native_run:", "native_sarif:", "native_note:", "native_finish:", "native_coverage:", "native_telemetry:")
            )
            for ch in old_chals
        )
        if only_native:
            s_root = session_dir.resolve()
            for ch in old_chals:
                for k_rel in ("report_file", "category_file"):
                    rf = str(ch.get(k_rel) or "").strip()
                    if rf and (rf.startswith("Challenge") or rf.startswith("02_Challenge_Writeups/")) and rf.endswith(".md"):
                        rp = session_dir / rf
                        try:
                            if rp.is_file() and not rp.is_symlink() and s_root in rp.resolve().parents:
                                rp.unlink(missing_ok=True)
                        except OSError:
                            pass
            # Sweep any leftover stale .md writeups under 02_Challenge_Writeups buckets & By_Category
            wr_root = session_dir / "02_Challenge_Writeups"
            if wr_root.is_dir() and not wr_root.is_symlink():
                for bucket_name in ("Solved_Verified", "Candidate_Flags", "Unsolved_Or_In_Progress"):
                    bdir = wr_root / bucket_name
                    if bdir.is_dir() and not bdir.is_symlink():
                        for old_md in list(bdir.glob("*.md")):
                            try:
                                if old_md.is_file() and not old_md.is_symlink() and s_root in old_md.resolve().parents:
                                    old_md.unlink(missing_ok=True)
                            except OSError:
                                pass
                by_cat_dir = wr_root / "By_Category"
                if by_cat_dir.is_dir() and not by_cat_dir.is_symlink():
                    for cdir in list(by_cat_dir.iterdir()):
                        if cdir.is_dir() and not cdir.is_symlink():
                            for old_md in list(cdir.glob("*.md")):
                                try:
                                    if old_md.is_file() and not old_md.is_symlink() and s_root in old_md.resolve().parents:
                                        old_md.unlink(missing_ok=True)
                                except OSError:
                                    pass
                            try:
                                if not any(cdir.iterdir()):
                                    cdir.rmdir()
                            except OSError:
                                pass
            # Rotate stale pre-v5 verification ledger so v4 cross-lab flag hashes do not trigger false contradictions
            old_ledger = session_dir / "evidence" / "verification_ledger.jsonl"
            if old_ledger.is_file() and not old_ledger.is_symlink():
                try:
                    archive_ledger = logs_dir / "verification_ledger.pre_v5.jsonl"
                    if archive_ledger.exists():
                        archive_ledger = logs_dir / f"verification_ledger.pre_v5_{int(time.time())}.jsonl"
                    shutil.move(str(old_ledger), str(archive_ledger))
                except OSError:
                    pass
            for stale_root in ("Session_Summary.md", "Session_Report.html", "Session_Report.pdf", ".sync.lock"):
                sp = session_dir / stale_root
                try:
                    if sp.is_file() and not sp.is_symlink():
                        sp.unlink(missing_ok=True)
                except OSError:
                    pass
            manifest["challenges"] = []
            manifest["next_challenge_number"] = 1
        manifest["layout_mode"] = "grouped"
        manifest["disclosure_mode"] = desired_disclosure
        manifest["native_sync_version"] = 7
        mgr._save_manifest(session_dir, manifest)
        legacy_mp = session_dir / "Evidence_Manifest.json"
        if legacy_mp.is_file() and not legacy_mp.is_symlink():
            try:
                legacy_mp.unlink(missing_ok=True)
            except OSError:
                pass
        _sweep_root_clutter_into_grouped_folders(session_dir)
        migrated = True

    tokens_changed = False
    if run_total_tokens > int(manifest.get("session_tokens_used") or 0):
        manifest["session_tokens_used"] = run_total_tokens
        mgr._save_manifest(session_dir, manifest)
        tokens_changed = True

    existing_by_key: dict[str, dict[str, Any]] = {}
    for ch in (manifest.get("challenges") or []):
        if isinstance(ch, dict):
            ck = str(ch.get("canonical_key") or "").strip()
            if ck:
                existing_by_key[ck] = ch

    recorded = 0
    updated = 0
    ordered_candidates = sorted(merged.values(), key=lambda r: r["sort_key"])
    for rec in ordered_candidates:
        rec_lab = rec["challenge_id"].upper() if re.match(r"^LAB-\d+$", str(rec["challenge_id"]), re.IGNORECASE) else ""
        keep_fl = rec["candidate_flag"]
        clean_title = str(rec["title"] or "")
        for stale_f in list(dict.fromkeys(m.group(0).strip() for m in _REAL_FLAG_RX.finditer(clean_title))):
            if not keep_fl or stale_f != keep_fl:
                if keep_fl:
                    clean_title = clean_title.replace(stale_f, keep_fl)
                else:
                    clean_title = clean_title.replace(stale_f, "").strip()
        if rec_lab and (not clean_title or re.match(r"^LAB-\d+\s*[:\-]?\s*$", clean_title, re.I)):
            clean_title = _clean_lab_title(rec_lab, "")
        rec["title"] = clean_title[:160]
        clean_summary = _filter_other_flags_from_text(rec["summary_text"], keep_fl, rec_lab)
        clean_impact = _filter_other_flags_from_text(rec["impact_text"], keep_fl, rec_lab)
        clean_tech = _filter_other_flags_from_text(rec["tech_analysis"], keep_fl, rec_lab)
        clean_poc_steps = _filter_other_flags_from_text(rec["poc_steps"], keep_fl, rec_lab)
        clean_ev = _filter_other_flags_from_text(rec["evidence_text"], keep_fl, rec_lab)
        clean_findings = [
            _filter_other_flags_from_text(str(fi_item), keep_fl, rec_lab)
            for fi_item in (rec["findings_list"] or [])
        ]
        clean_findings = [x for x in clean_findings if x]
        clean_val_outs = [
            _filter_other_flags_from_text(str(vo), keep_fl, rec_lab)
            for vo in (rec["validator_outputs"] or [])
        ]
        clean_val_outs = [x for x in clean_val_outs if x]

        desc_md, meth_md, obs_list, cmd_list, supp_md = _build_rich_markdown_sections(
            target_url=rec["target_url"],
            cwe=rec["cwe"],
            cvss=rec["cvss"],
            severity=rec["severity"],
            summary_text=clean_summary,
            impact_text=clean_impact,
            tech_analysis=clean_tech,
            poc_steps=clean_poc_steps,
            poc_script=rec["poc_script"],
            remediation=rec["remediation"],
            findings_list=clean_findings,
            exec_commands=rec["exec_commands"],
            evidence_text=clean_ev,
            validator_outputs=clean_val_outs,
        )
        from ctf.session_documentation import _classify_challenge_category_folder
        expected_cat_folder = _classify_challenge_category_folder(rec["category"], rec["title"], desc_md)
        sig_payload = json.dumps({
            "ck": rec["canonical_key"],
            "title": rec["title"],
            "contrib": rec["contributor_id"],
            "flag": keep_fl,
            "acc": rec["flag_accepted"],
            "dws": bool(rec.get("flag_diff_ws")),
            "desc": desc_md,
            "meth": meth_md,
            "cmds": cmd_list,
            "supp": supp_md,
            "tools": rec["tools_used"],
            "cat_folder": expected_cat_folder,
        }, sort_keys=True)
        content_sig = hashlib.sha256(sig_payload.encode("utf-8", errors="ignore")).hexdigest()[:24]

        prev_entry = existing_by_key.get(rec["canonical_key"])
        if prev_entry is not None and prev_entry.get("native_content_sig") == content_sig:
            continue

        try:
            mgr.update_or_record_challenge_finding(
                session_name=session_name,
                challenge_id=rec["challenge_id"],
                title=rec["title"],
                category=rec["category"],
                contributor_id=rec["contributor_id"],
                contributing_agents=rec.get("contributing_agents"),
                description=desc_md,
                observations=obs_list,
                local_artifacts=rec["local_artifacts"],
                methodology=meth_md,
                tools_used=rec["tools_used"],
                commands_recorded=cmd_list,
                supporting_output=supp_md,
                candidate_flag=keep_fl,
                disclosure_mode=desired_disclosure,
                verifier_id=rec["verifier_id"],
                expected_flag_sha256=rec["expected_flag_sha256"],
                platform_receipt=rec["validator_receipt"],
                fixture_proof=rec["fixture_proof"],
                limitations=rec["limitations"],
                submission_status=rec["submission_status"],
                provenance_source=rec["provenance_source"],
                kb_references=rec["kb_references"],
                model_used=rec["model_used"],
                tokens_used=rec["tokens_used"],
                canonical_key=rec["canonical_key"],
            )
        except Exception as _rec_exc:
            _log_sync_error(session_dir, f"record_challenge:{rec.get('challenge_id')}", _rec_exc)
            continue

        # Stamp content signature onto manifest record so unchanged ticks skip disk rewrites
        cur_m = mgr.get_session(session_name)
        for ch in cur_m.get("challenges") or []:
            if ch.get("canonical_key") == rec["canonical_key"]:
                ch["native_content_sig"] = content_sig
                existing_by_key[rec["canonical_key"]] = ch
                break
        mgr._save_manifest(session_dir, cur_m)
        if prev_entry is not None:
            updated += 1
        else:
            recorded += 1

    cur_latest = mgr.get_session(session_name)
    rep_dir = session_dir / "01_Summary_Reports"
    missing_summary = any(
        not (rep_dir / fn).is_file()
        for fn in ("Session_Summary.md", "Session_Report.html", "Session_Report.pdf")
    )
    stale_count = int((cur_latest.get("reports") or {}).get("challenge_count", -1)) != len(cur_latest.get("challenges") or [])
    if migrated or recorded > 0 or updated > 0 or tokens_changed or missing_summary or stale_count:
        mgr.export_session_reports(session_name)
    _sweep_root_clutter_into_grouped_folders(session_dir)
    return {
        "ok": True,
        "session_name": session_name,
        "recorded": recorded,
        "updated": updated,
        "total": len(merged),
        "run_dir": str(run_dir),
    }


def cmd_sync_once(args: argparse.Namespace) -> int:
    baseline = set(json.loads(args.baseline_json)) if args.baseline_json else set()
    ctf_session = str(
        getattr(args, "ctf_session", "") or os.environ.get("STRIX_CTF_SESSION") or ""
    ).strip()
    if ctf_session and os.environ.get("STRIX_CTF_MODE", "1").strip() == "1":
        _sync_ctf_session_from_native_run(
            session_name=ctf_session,
            runs_dir=Path(args.runs_dir),
            baseline=baseline,
            resume_run=args.resume_run or "",
        )
        return 0
    do_sync(
        domain=args.domain,
        domain_dir=Path(args.domain_dir),
        runs_dir=Path(args.runs_dir),
        baseline=baseline,
        stamp=args.stamp,
        resume_run=args.resume_run or "",
    )
    return 0


def cmd_watch(args: argparse.Namespace) -> int:
    baseline = set(json.loads(args.baseline_json)) if args.baseline_json else set()
    domain_dir = Path(args.domain_dir)
    runs_dir = Path(args.runs_dir)
    ctf_session = str(getattr(args, "ctf_session", "") or os.environ.get("STRIX_CTF_SESSION") or "").strip()
    use_ctf_session = bool(ctf_session and os.environ.get("STRIX_CTF_MODE", "1").strip() == "1")
    stop = False

    def handle_sig(*_):
        nonlocal stop
        stop = True

    def _run_tick() -> None:
        if use_ctf_session:
            _sync_ctf_session_from_native_run(
                session_name=ctf_session,
                runs_dir=runs_dir,
                baseline=baseline,
                resume_run=args.resume_run or "",
                quiet_poll=True,
            )
        else:
            do_sync(args.domain, domain_dir, runs_dir, baseline, args.stamp, args.resume_run or "")

    signal.signal(signal.SIGTERM, handle_sig)
    signal.signal(signal.SIGINT, handle_sig)

    while not stop and pid_alive(args.parent_pid):
        try:
            _run_tick()
        except Exception:
            pass
        for _ in range(8):  # 4 seconds in 0.5s increments for prompt exit
            if stop or not pid_alive(args.parent_pid):
                break
            time.sleep(0.5)

    # Final flush before exiting
    try:
        _run_tick()
    except Exception:
        pass
    if not stop and not pid_alive(args.parent_pid):
        try:
            from nexus.resource_hygiene import terminate_session_backends_immediately
            terminate_session_backends_immediately(session_pid=int(args.parent_pid or 0))
        except Exception:
            pass
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init")
    p_init.add_argument("--target", action="append", default=[])
    p_init.add_argument("--target-list", action="append", default=[])
    p_init.add_argument("--runs-dir", required=True)
    p_init.add_argument("--resume-run", default="")
    p_init.add_argument("--prompt", default="")
    p_init.add_argument("--category", default="")

    for name in ("sync-once", "watch"):
        p = sub.add_parser(name)
        p.add_argument("--domain", required=True)
        p.add_argument("--domain-dir", required=True)
        p.add_argument("--runs-dir", required=True)
        p.add_argument("--baseline-json", default="[]")
        p.add_argument("--stamp", required=True)
        p.add_argument("--resume-run", default="")
        p.add_argument("--ctf-session", default="")
        if name == "watch":
            p.add_argument("--parent-pid", type=int, required=True)

    args = ap.parse_args()
    if args.cmd == "init":
        return cmd_init(args)
    if args.cmd == "sync-once":
        return cmd_sync_once(args)
    return cmd_watch(args)


if __name__ == "__main__":
    raise SystemExit(main())
