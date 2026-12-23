#!/usr/bin/env python3
"""
Operator-Defined Session Naming & Evidence-Backed Desktop Documentation (`ctf/session_documentation.py`).

Implements Sections 8, 9, and 10 of the Native Hybrid STRIX CTF Architecture Reconstruction:
    - Default storage layout:
        ~/Desktop/Strix_Hybrid-CTF_V1/<SESSION_NAME>/
            ├── Challenge1_<ActualAgentName>.md
            ├── Challenge2_<ActualAgentName>.md
            ├── Session_Summary.md
            ├── Session_Report.html
            ├── Session_Report.pdf
            ├── Evidence_Manifest.json
            ├── evidence/
            └── Logs/
  - Strict sanitization of session names and filenames (prevents traversal, symlinks, overwrites, cross-session mixing).
  - Operator-defined session name independent of any target hostname.
  - All 17 Section-9 fields on every individual Markdown flag report (zero fabricated commands/outputs/PoCs/flags).
  - Interruption recovery (in-flight challenges marked INTERRUPTED without losing evidence).
  - Disclosure-controlled flag presentation (`masked` by default, `redacted`, or explicit `plaintext`).
"""
from __future__ import annotations

import hashlib
import html
import json
import os
import re
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from strix_paths import APP_NAME, APP_PHASE, APP_VERSION, DEFAULT_DESKTOP_ROOT_NAME, TECHNICAL_ID
from ctf.verification_7state import (
    AppendOnlyVerificationLedger,
    VERIFICATION_STATES_7,
    mask_flag,
    sha256_text,
    verify_challenge_outcome,
)

_RESERVED_WIN_NAMES = frozenset({
    "CON", "PRN", "AUX", "NUL",
    "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
    "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
})
_SAFE_TOKEN_RX = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._\-]{0,79}$")
_URL_HOST_LIKE_RX = re.compile(r"^(?:https?://|[0-9]{1,3}(?:\.[0-9]{1,3}){3}$)", re.IGNORECASE)
_LAB_FILENAME_RX = re.compile(r"^LAB-\d+$", re.IGNORECASE)

_CATEGORY_RULES: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("NoSQL_LDAP_And_XPath", ("nosql", "mongodb", "ldap", "xpath", "jsonpath")),
    ("SQL_Injection", ("sql injection", "sqli", "union select", "blind sql", "error-based sql", "boolean-based sql", "time-based sql", "sql search")),
    ("Cross_Site_Scripting_XSS", ("cross-site scripting", "cross site scripting", "xss", "dom-based xss", "stored xss", "reflected xss", "script injection")),
    ("CRLF_And_Header_Injection", ("crlf", "cr lf", "log injection", "header injection", "host header", "response splitting", "cache poison", "web cache", "unkeyed header")),
    ("SSRF", ("ssrf", "server-side request forgery", "server side request forgery")),
    ("CSRF", ("csrf", "cross-site request forgery", "cross site request forgery")),
    ("XXE", ("xxe", "xml external entity")),
    ("Template_Injection_SSTI", ("ssti", "template injection", "jinja", "twig", "freemarker", "handlebars injection")),
    ("Command_Injection_RCE", ("command injection", "cmdi", "os command", "remote code execution", "rce", "deserialization", "eval injection")),
    ("Path_Traversal_And_Files", ("path traversal", "directory traversal", "lfi", "rfi", "local file", "remote file", "file inclusion", "arbitrary file", "file upload", "zip slip", "symlink")),
    ("Access_Control_And_IDOR", ("idor", "bola", "bfla", "broken access", "access control", "privilege escalation", "mass assignment", "authorization bypass", "horizontal privilege", "vertical privilege", "multi-tenant", "missing authz", "insecure direct object")),
    ("Auth_Session_And_JWT", ("jwt", "json web token", "oauth", "oidc", "saml", "session fixation", "session hijack", "cookie", "mfa", "totp", "2fa", "password reset", "account takeover", "authentication bypass", "broken authentication", "login bypass", "credential", "brute force", "weak auth")),
    ("API_And_GraphQL", ("graphql", "grpc", "websocket", "openapi", "swagger", "rest api", "api rate limit", "rate limiting", "endpoint enumeration", "introspection", "batch", "amplif", "pagination")),
    ("Other_Injection", ("csv formula", "formula injection", "open redirect", "http smuggling", "request smuggling", "parameter pollution", "prototype pollution", "redos", "regex dos", "json injection", "injection")),
    ("Info_Disclosure_And_Misconfig", ("information disclosure", "info disclosure", "sensitive data", "misconfiguration", "misconfig", "exposed", ".git", "source map", "backup file", "directory listing", "cors", "csp", "clickjacking", "debug endpoint", "hardcoded secret", "stack trace", "robots.txt", "verbose error", "hidden field", "client-side", "comment leak", "secret leak")),
    ("Business_Logic_And_Crypto", ("race condition", "toctou", "business logic", "price manipulation", "negative quantity", "coupon", "workflow bypass", "payment", "crypto", "padding oracle", "weak hash", "prng", "ecb", "cbc", "rsa", "xor", "cipher", "replay")),
)


def _match_category_keywords(text: str) -> str:
    low = f" {str(text or '').lower()} "
    if not low.strip():
        return ""
    for folder, keywords in _CATEGORY_RULES:
        for kw in keywords:
            if kw.startswith(".") or " " in kw or "-" in kw:
                if kw in low:
                    return folder
            elif re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", low):
                return folder
    return ""


def _classify_challenge_category_folder(category: str, title: str, description: str) -> str:
    """Classify a finding into a clean, readable vulnerability-category folder name."""
    cat_raw = str(category or "").strip()
    cat_low = cat_raw.lower()
    if cat_low and cat_low not in ("web", "misc", "other", "general", "unknown", "ctf", "findings", "finding", "vulnerability", "vulnerabilities", "security", "report", "reports"):
        matched = _match_category_keywords(cat_low)
        if matched:
            return matched
    for field_txt in (title, description[:600]):
        matched = _match_category_keywords(field_txt)
        if matched:
            return matched
    if (
        cat_raw
        and cat_low not in ("web", "misc", "other", "general", "unknown", "ctf", "findings", "finding", "vulnerability", "vulnerabilities", "security", "report", "reports")
        and len(cat_raw.split()) <= 2
        and "cwe-" not in cat_low
        and "accessibility" not in cat_low
        and "existence" not in cat_low
    ):
        try:
            return sanitize_identifier(cat_raw.replace(" ", "_"), kind="category", fallback="Web_Security")
        except ValueError:
            pass
    return "Web_Security"


def _status_bucket_folder(verification_status: str, has_flag: bool) -> str:
    """Route each challenge writeup into a clear status bucket folder."""
    st = str(verification_status or "").upper()
    if st in ("SOLVED_VERIFIED", "FLAG_FOUND_UNSUBMITTED"):
        return "Solved_Verified"
    if has_flag or st in ("FLAG_UNVERIFIED", "PARTIALLY_SOLVED"):
        return "Candidate_Flags"
    return "Unsolved_Or_In_Progress"


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def resolve_desktop_dir(override: str | Path | None = None) -> Path:
    """Resolve Desktop dynamically (`override` -> `$STRIX_CTF_DESKTOP_DIR` -> `xdg-user-dir DESKTOP` -> `~/Desktop`)."""
    raw = str(override or os.environ.get("STRIX_CTF_DESKTOP_DIR") or "").strip()
    if raw:
        p = Path(raw).expanduser().resolve()
        p.mkdir(parents=True, exist_ok=True)
        return p
    try:
        out = subprocess.check_output(
            ["xdg-user-dir", "DESKTOP"], text=True, stderr=subprocess.DEVNULL, timeout=2
        ).strip()
        if out and Path(out).is_absolute():
            p = Path(out).expanduser()
            p.mkdir(parents=True, exist_ok=True)
            return p
    except Exception:
        pass
    p = Path.home() / "Desktop"
    p.mkdir(parents=True, exist_ok=True)
    return p


def sanitize_identifier(raw: str, *, kind: str = "session", fallback: str = "") -> str:
    """
    Strictly sanitize a session name, phase number, or contributor identifier.

    Raises ValueError on directory traversal, separators, NUL/control characters,
    reserved device names, or empty input (unless fallback is provided).
    """
    val = str(raw or "").strip()
    if not val:
        if fallback:
            return fallback
        raise ValueError(f"Empty {kind} name is not allowed.")
    if "\x00" in val or any(ord(c) < 32 or ord(c) == 127 for c in val):
        raise ValueError(f"Invalid control character in {kind} name.")
    if "/" in val or "\\" in val or ".." in val:
        raise ValueError(f"Path separator or traversal sequence rejected in {kind} name: {val!r}")
    if kind == "session" and _URL_HOST_LIKE_RX.match(val):
        raise ValueError(
            f"Session name {val!r} looks like a URL or IP address. "
            "Use an operator-chosen session name independent of any target hostname."
        )
    cleaned = re.sub(r"\s+", "_", val)
    cleaned = re.sub(r"[^A-Za-z0-9._\-]", "", cleaned)
    cleaned = cleaned.strip("._-")
    if not cleaned or cleaned in (".", ".."):
        raise ValueError(f"Sanitized {kind} name is empty for input {val!r}.")
    if cleaned.upper().split(".")[0] in _RESERVED_WIN_NAMES:
        cleaned = f"{cleaned}_s"
    if len(cleaned) > 80:
        cleaned = cleaned[:80].rstrip("._-")
    if not _SAFE_TOKEN_RX.match(cleaned):
        raise ValueError(f"Sanitized {kind} name {cleaned!r} failed strict validation.")
    return cleaned


def _atomic_write_text(path: Path, content: str, *, mode: int = 0o600) -> None:
    if path.is_symlink():
        raise ValueError(f"Refusing to write through symlink: {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, mode)
        os.replace(tmp_name, str(path))
    except Exception:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
        raise


def _atomic_write_json(path: Path, data: Any, *, mode: int = 0o600) -> None:
    _atomic_write_text(path, json.dumps(data, indent=2, sort_keys=False) + "\n", mode=mode)


def _ensure_safe_subdir(root: Path, child: Path) -> Path:
    if child.is_symlink():
        raise ValueError(f"Refusing symlink directory: {child}")
    child.mkdir(parents=True, exist_ok=True)
    if child.resolve().parent != root.resolve() and root.resolve() not in child.resolve().parents:
        raise ValueError(f"Path escaped session boundary: {child}")
    return child


def _safe_md_fence(text: str, lang: str = "text") -> str:
    """Wrap text in a Markdown code fence strictly longer than any backtick sequence inside."""
    body = str(text or "")
    runs = [len(m.group(0)) for m in re.finditer(r"`+", body)]
    n = max(3, max(runs, default=0) + 1)
    fence = "`" * n
    return f"{fence}{lang}\n{body}\n{fence}"


def _truncate_balanced(text: str, max_len: int = 8000) -> str:
    """Truncate text without leaving an odd/unclosed triple-backtick fence."""
    s = str(text or "")
    if len(s) > max_len:
        s = s[:max_len].rstrip() + "\n... [truncated]"
    if len(re.findall(r"(?m)^[ \t]*```", s)) % 2 == 1:
        s += "\n```"
    return s


_CTF_FLAG_TOKEN_RE = re.compile(r"\b((?:(?i:ctf|flag|htb|thm|picoctf|strix|fl4g)|[A-Z][A-Z0-9_-]{1,15}))\{([^\s{};\"']{3,180})\}")


def _mask_ctf_tokens_in_text(
    text: str,
    candidate_flag: str = "",
    flag_display: str = "",
    eff_disclosure: str = "masked",
) -> str:
    """Mask exact candidate_flag and genuine CTF flag tokens without mangling CSS/JS/code braces."""
    out = str(text or "")
    if eff_disclosure == "plaintext":
        return out
    eff_display = flag_display or (mask_flag(candidate_flag) if (candidate_flag and eff_disclosure == "masked") else "[REDACTED_BY_POLICY]")
    if candidate_flag:
        out = out.replace(candidate_flag, eff_display)
    if "{" not in out:
        return out

    def _repl(m: re.Match[str]) -> str:
        prefix, body = m.group(1), m.group(2)
        if body.startswith("[REDACTED") or "***" in body or prefix.lower() in ("http", "https"):
            return m.group(0)
        return mask_flag(m.group(0)) if eff_disclosure == "masked" else "[REDACTED_BY_POLICY]"

    return _CTF_FLAG_TOKEN_RE.sub(_repl, out)


def _render_flag_display(flag_value: str, mode: str) -> str:
    if not flag_value:
        return "NOT_FOUND"
    m = str(mode or "masked").lower()
    if m == "redacted":
        return "[REDACTED_BY_POLICY]"
    if m == "plaintext":
        return flag_value
    return mask_flag(flag_value)


def _render_pdf_from_html(html_text: str, pdf_path: Path, fallback_lines: list[str]) -> dict[str, Any]:
    """Generate a verified PDF report using WeasyPrint (primary) or ReportLab (fallback)."""
    if pdf_path.is_symlink():
        raise ValueError(f"Refusing to write PDF through symlink: {pdf_path}")
    tmp_pdf = pdf_path.with_suffix(".pdf.tmp")
    engine_used = ""
    try:
        import weasyprint  # type: ignore

        weasyprint.HTML(string=html_text).write_pdf(str(tmp_pdf))
        engine_used = "weasyprint"
    except Exception:
        try:
            from reportlab.lib.pagesizes import letter  # type: ignore
            from reportlab.pdfgen import canvas  # type: ignore

            c = canvas.Canvas(str(tmp_pdf), pagesize=letter)
            width, height = letter
            y = height - 48
            c.setFont("Helvetica-Bold", 13)
            for idx, ln in enumerate(fallback_lines):
                if y < 48:
                    c.showPage()
                    y = height - 48
                    c.setFont("Helvetica", 9)
                if idx > 0:
                    c.setFont("Helvetica", 9)
                c.drawString(40, y, str(ln)[:110])
                y -= 13
            c.save()
            engine_used = "reportlab"
        except Exception as exc:
            raise RuntimeError(f"PDF generation failed (neither weasyprint nor reportlab succeeded): {exc}") from exc
    os.chmod(tmp_pdf, 0o600)
    os.replace(tmp_pdf, pdf_path)
    raw = pdf_path.read_bytes()
    return {
        "engine": engine_used,
        "bytes": len(raw),
        "header_valid": raw.startswith(b"%PDF-"),
        "sha256": _sha256_bytes(raw),
    }


def resolve_evidence_dir(session_dir: Path, *, create: bool = False) -> Path:
    """Prefer lowercase `evidence/` (V1 standard) while falling back to legacy `Evidence/` when reading."""
    v1_dir = session_dir / "evidence"
    legacy_dir = session_dir / "Evidence"
    if not create and not v1_dir.exists() and legacy_dir.is_dir() and not legacy_dir.is_symlink():
        return legacy_dir
    if create:
        return _ensure_safe_subdir(session_dir, v1_dir)
    return v1_dir


class CTFSessionDocumentationManager:
    """Manages operator-named CTF sessions and evidence-backed documentation on Desktop."""

    def __init__(
        self,
        *,
        desktop_dir: str | Path | None = None,
        phase_num: str | None = None,
    ) -> None:
        self.desktop_dir = resolve_desktop_dir(desktop_dir)
        self.phase_num = sanitize_identifier(phase_num or APP_PHASE, kind="phase")
        v1_tokens = {APP_PHASE, TECHNICAL_ID, DEFAULT_DESKTOP_ROOT_NAME, "V1", "V1.0.0"}
        folder_name = DEFAULT_DESKTOP_ROOT_NAME if (phase_num is None or self.phase_num in v1_tokens) else f"Strix_ctf-{self.phase_num}"
        self.phase_root = _ensure_safe_subdir(
            self.desktop_dir,
            self.desktop_dir / folder_name,
        )

    def create_or_resume_session(
        self,
        session_name: str,
        *,
        operator_note: str = "",
        resume_existing: bool = True,
        allow_create_unique_on_collision: bool = False,
        disclosure_mode: str = "masked",
        grouped_layout: bool = False,
        quiet_poll: bool = False,
    ) -> dict[str, Any]:
        safe_name = sanitize_identifier(session_name, kind="session")
        if disclosure_mode not in ("masked", "redacted", "plaintext"):
            disclosure_mode = "masked"
        session_dir = self.phase_root / safe_name
        if session_dir.exists():
            if session_dir.is_symlink():
                raise ValueError(f"Refusing symlink session directory: {session_dir}")
            if not resume_existing:
                if not allow_create_unique_on_collision:
                    raise FileExistsError(
                        f"Session '{safe_name}' already exists at {session_dir}. "
                        "Use resume_existing=True or allow_create_unique_on_collision=True to avoid overwriting."
                    )
                suffix = 2
                while (self.phase_root / f"{safe_name}_{suffix:02d}").exists():
                    suffix += 1
                safe_name = f"{safe_name}_{suffix:02d}"
                session_dir = self.phase_root / safe_name

        _ensure_safe_subdir(self.phase_root, session_dir)
        ev_dir = resolve_evidence_dir(session_dir, create=True)
        _ensure_safe_subdir(session_dir, session_dir / "Logs")
        os.chmod(session_dir, 0o700)

        ev_manifest_path = ev_dir / "Evidence_Manifest.json"
        root_manifest_path = session_dir / "Evidence_Manifest.json"
        existing_mp = ev_manifest_path if ev_manifest_path.is_file() else (root_manifest_path if root_manifest_path.is_file() else None)
        now = _utc_now()
        if existing_mp is not None:
            manifest = self._load_manifest(session_dir)
            if quiet_poll:
                need_save = False
                if grouped_layout and manifest.get("layout_mode") != "grouped":
                    manifest["layout_mode"] = "grouped"
                    need_save = True
                if manifest.get("layout_mode") == "grouped":
                    _ensure_safe_subdir(session_dir, session_dir / "01_Summary_Reports")
                    wr_dir = _ensure_safe_subdir(session_dir, session_dir / "02_Challenge_Writeups")
                    for sub in ("Solved_Verified", "Candidate_Flags", "Unsolved_Or_In_Progress", "By_Category"):
                        _ensure_safe_subdir(wr_dir, wr_dir / sub)
                    if root_manifest_path.is_file() and not root_manifest_path.is_symlink():
                        need_save = True
                if need_save:
                    self._save_manifest(session_dir, manifest)
                    if manifest.get("layout_mode") == "grouped" and root_manifest_path.is_file() and not root_manifest_path.is_symlink():
                        try:
                            root_manifest_path.unlink(missing_ok=True)
                        except OSError:
                            pass
                return manifest
            manifest["resumed_at_utc"] = now
            manifest["resume_count"] = int(manifest.get("resume_count", 0)) + 1
            manifest["status"] = "ACTIVE"
            if grouped_layout:
                manifest["layout_mode"] = "grouped"
        else:
            session_id = f"SES-{_sha256_bytes(f'{safe_name}:{now}:{os.getpid()}'.encode())[:12].upper()}"
            manifest = {
                "schema_version": "strix-hybrid-ctf-v1-session-manifest",
                "product_name": APP_NAME,
                "technical_id": TECHNICAL_ID,
                "release_version": APP_VERSION,
                "app_name": APP_NAME,
                "app_version": APP_VERSION,
                "phase_num": self.phase_num,
                "session_id": session_id,
                "session_name": safe_name,
                "session_dir": str(session_dir),
                "operator_note": operator_note.strip()[:500],
                "disclosure_mode": disclosure_mode,
                "status": "ACTIVE",
                "created_at_utc": now,
                "updated_at_utc": now,
                "resume_count": 0,
                "next_challenge_number": 1,
                "challenges": [],
                "evidence_files": [],
                "log_files": [],
                **({"layout_mode": "grouped"} if grouped_layout else {}),
            }

        if manifest.get("layout_mode") == "grouped":
            _ensure_safe_subdir(session_dir, session_dir / "01_Summary_Reports")
            wr_dir = _ensure_safe_subdir(session_dir, session_dir / "02_Challenge_Writeups")
            for sub in ("Solved_Verified", "Candidate_Flags", "Unsolved_Or_In_Progress", "By_Category"):
                _ensure_safe_subdir(wr_dir, wr_dir / sub)
            # Migrate legacy root manifest cleanly into evidence/Evidence_Manifest.json
            self._save_manifest(session_dir, manifest)
            if root_manifest_path.is_file() and not root_manifest_path.is_symlink():
                try:
                    root_manifest_path.unlink(missing_ok=True)
                except OSError:
                    pass
        else:
            self._save_manifest(session_dir, manifest)
        # Append session lifecycle log entry
        self._append_log(session_dir, f"[{now}] session_ready name={safe_name} id={manifest['session_id']} resumes={manifest['resume_count']}")
        return manifest

    def _manifest_path(self, session_dir: Path, manifest: dict[str, Any] | None = None) -> Path:
        ev_dir = resolve_evidence_dir(session_dir, create=False)
        ev_mp = ev_dir / "Evidence_Manifest.json"
        root_mp = session_dir / "Evidence_Manifest.json"
        if manifest is not None and manifest.get("layout_mode") == "grouped":
            return resolve_evidence_dir(session_dir, create=True) / "Evidence_Manifest.json"
        if ev_mp.is_file() or ev_mp.is_symlink():
            return ev_mp
        if root_mp.is_file() or root_mp.is_symlink():
            return root_mp
        return root_mp

    def list_sessions(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        if not self.phase_root.is_dir():
            return out
        for child in sorted(self.phase_root.iterdir()):
            if not child.is_dir() or child.is_symlink():
                continue
            mp = self._manifest_path(child)
            if not mp.is_file() or mp.is_symlink():
                continue
            try:
                m = json.loads(mp.read_text(encoding="utf-8"))
                chals = m.get("challenges") or []
                counts: dict[str, int] = {s: 0 for s in VERIFICATION_STATES_7}
                for ch in chals:
                    st = str(ch.get("verification_status") or "UNSOLVED")
                    if st in counts:
                        counts[st] += 1
                rep_dir = child / "01_Summary_Reports"
                out.append({
                    "session_id": m.get("session_id"),
                    "session_name": m.get("session_name") or child.name,
                    "session_dir": str(child),
                    "phase_num": m.get("phase_num") or self.phase_num,
                    "status": m.get("status", "ACTIVE"),
                    "layout_mode": m.get("layout_mode", "flat"),
                    "disclosure_mode": m.get("disclosure_mode", "masked"),
                    "created_at_utc": m.get("created_at_utc"),
                    "updated_at_utc": m.get("updated_at_utc"),
                    "challenge_count": len(chals),
                    "status_counts": counts,
                    "has_summary_md": (rep_dir / "Session_Summary.md").is_file() or (child / "Session_Summary.md").is_file(),
                    "has_report_html": (rep_dir / "Session_Report.html").is_file() or (child / "Session_Report.html").is_file(),
                    "has_report_pdf": (rep_dir / "Session_Report.pdf").is_file() or (child / "Session_Report.pdf").is_file(),
                })
            except Exception:
                continue
        return out

    def get_session(self, session_name: str) -> dict[str, Any]:
        safe_name = sanitize_identifier(session_name, kind="session")
        session_dir = self.phase_root / safe_name
        if not session_dir.is_dir() or session_dir.is_symlink():
            raise FileNotFoundError(f"Session not found: {safe_name}")
        return self._load_manifest(session_dir)

    def _load_manifest(self, session_dir: Path) -> dict[str, Any]:
        mp = self._manifest_path(session_dir)
        if mp.is_symlink():
            raise ValueError(f"Refusing symlink manifest: {mp}")
        return json.loads(mp.read_text(encoding="utf-8"))

    def _save_manifest(self, session_dir: Path, manifest: dict[str, Any]) -> None:
        manifest["updated_at_utc"] = _utc_now()
        mp = self._manifest_path(session_dir, manifest)
        _atomic_write_json(mp, manifest, mode=0o600)

    def _append_log(self, session_dir: Path, line: str) -> Path:
        log_dir = _ensure_safe_subdir(session_dir, session_dir / "Logs")
        log_path = log_dir / "session_events.log"
        if log_path.is_symlink():
            raise ValueError(f"Refusing symlink log: {log_path}")
        with log_path.open("a", encoding="utf-8") as fh:
            fh.write(line.rstrip("\n") + "\n")
        os.chmod(log_path, 0o600)
        return log_path

    def record_evidence_file(self, session_name: str, source_path: str | Path, *, label: str = "") -> dict[str, Any]:
        """Copy an approved local evidence artifact into `Evidence/` with SHA-256 tracking (zero overwrite)."""
        safe_name = sanitize_identifier(session_name, kind="session")
        session_dir = self.phase_root / safe_name
        manifest = self._load_manifest(session_dir)
        src = Path(source_path).expanduser()
        if not src.is_file() or src.is_symlink():
            raise FileNotFoundError(f"Evidence source must be a regular non-symlink file: {src}")
        ev_dir = resolve_evidence_dir(session_dir, create=True)
        safe_fn = sanitize_identifier(label or src.name, kind="evidence")
        dst = ev_dir / safe_fn
        idx = 2
        while dst.exists():
            stem = Path(safe_fn).stem
            suf = Path(safe_fn).suffix
            dst = ev_dir / f"{stem}_{idx:02d}{suf}"
            idx += 1
        data = src.read_bytes()
        if dst.is_symlink():
            raise ValueError("Refusing symlink write.")
        dst.write_bytes(data)
        os.chmod(dst, 0o600)
        digest = _sha256_bytes(data)
        rec = {
            "filename": dst.name,
            "relative_path": f"{ev_dir.name}/{dst.name}",
            "original_name": src.name,
            "size_bytes": len(data),
            "sha256": digest,
            "recorded_at_utc": _utc_now(),
        }
        manifest.setdefault("evidence_files", []).append(rec)
        self._save_manifest(session_dir, manifest)
        self._append_log(session_dir, f"[{rec['recorded_at_utc']}] evidence_added file={rec['relative_path']} sha256={digest}")
        return rec

    def record_challenge_finding(
        self,
        *,
        session_name: str,
        challenge_id: str,
        title: str,
        category: str,
        contributor_id: str,
        description: str,
        observations: list[str] | None = None,
        local_artifacts: list[str] | None = None,
        methodology: str = "",
        tools_used: list[str] | None = None,
        commands_recorded: list[str] | None = None,
        supporting_output: str = "",
        candidate_flag: str = "",
        disclosure_mode: str | None = None,
        verifier_id: str = "AG-12-Verifier",
        expected_flag_sha256: str = "",
        platform_receipt: dict[str, Any] | None = None,
        fixture_proof: dict[str, Any] | None = None,
        limitations: str = "",
        submission_status: str = "unsubmitted",
        provenance_source: str = "",
        partial_progress_notes: str = "",
        interrupted: bool = False,
        inconclusive_reason: str = "",
        contributing_agents: list[str] | None = None,
        kb_references: list[str] | None = None,
        model_used: str = "",
        tokens_used: int = 0,
        canonical_key: str = "",
        existing_challenge_number: int | None = None,
        overwrite_existing: bool = False,
    ) -> dict[str, Any]:
        """
        Independently verify and document one challenge finding as `ChallengeN_<ActualAgentName>.md`.

        All 17 Section-9 fields are written truthfully; missing values remain `NOT_RECORDED`.
        """
        safe_session = sanitize_identifier(session_name, kind="session")
        session_dir = self.phase_root / safe_session
        manifest = self._load_manifest(session_dir)
        eff_disclosure = disclosure_mode or str(manifest.get("disclosure_mode") or "masked")
        safe_agent = sanitize_identifier(contributor_id, kind="agent")
        safe_chal_id = sanitize_identifier(challenge_id, kind="challenge_id")

        # Hash any existing local artifacts without fabricating missing files
        artifact_records: list[dict[str, Any]] = []
        artifact_hashes: list[str] = []
        for art in (local_artifacts or []):
            ap = Path(art).expanduser()
            if ap.is_file() and not ap.is_symlink():
                h = _sha256_file(ap)
                artifact_hashes.append(h)
                artifact_records.append({"path": str(ap), "sha256": h, "size_bytes": ap.stat().st_size, "exists": True})
            else:
                artifact_records.append({"path": str(art), "sha256": "NOT_AVAILABLE", "exists": False})

        # Compute supporting output hash if provided
        supp_text = str(supporting_output or "")
        supp_sha = _sha256_bytes(supp_text.encode("utf-8")) if supp_text else "NOT_RECORDED"

        # Independent 7-state verification (proposer != verifier!) with hash-chained ledger
        ledger = AppendOnlyVerificationLedger(
            resolve_evidence_dir(session_dir, create=True) / "verification_ledger.jsonl"
        )
        verification = verify_challenge_outcome(
            challenge_id=safe_chal_id,
            proposer_id=contributor_id,
            verifier_id=verifier_id,
            candidate_flag=candidate_flag,
            expected_flag_sha256=expected_flag_sha256,
            platform_receipt=platform_receipt,
            fixture_proof=fixture_proof,
            partial_progress_notes=partial_progress_notes,
            interrupted=interrupted,
            inconclusive_reason=inconclusive_reason,
            submission_status=submission_status,
            artifact_sha256s=artifact_hashes,
            ledger=ledger,
        )

        # Reuse existing sequence number & report file when updating an entry in-place
        existing_idx: int | None = None
        if overwrite_existing:
            ch_list = manifest.get("challenges") or []
            for idx_c, ch_c in enumerate(ch_list):
                if not isinstance(ch_c, dict):
                    continue
                if existing_challenge_number is not None and int(ch_c.get("challenge_number") or 0) == int(existing_challenge_number):
                    existing_idx = idx_c
                    break
                if canonical_key and str(ch_c.get("canonical_key") or "") == canonical_key:
                    existing_idx = idx_c
                    break
                if not canonical_key and str(ch_c.get("challenge_id") or "") == safe_chal_id:
                    existing_idx = idx_c
                    break

        is_grouped = manifest.get("layout_mode") == "grouped"
        prev_report_rel = ""
        prev_category_rel = ""
        if existing_idx is not None:
            prev_rec = manifest["challenges"][existing_idx]
            cnum = int(prev_rec.get("challenge_number") or existing_idx + 1)
            prev_report_rel = str(prev_rec.get("report_file") or "").strip()
            prev_category_rel = str(prev_rec.get("category_file") or "").strip()
        else:
            cnum = int(manifest.get("next_challenge_number", len(manifest.get("challenges", [])) + 1))
            manifest["next_challenge_number"] = cnum + 1

        bucket_folder = ""
        cat_folder = ""
        cat_rel = ""
        cat_path: Path | None = None
        if is_grouped:
            bucket_folder = _status_bucket_folder(verification["status"], bool(candidate_flag))
            cat_folder = _classify_challenge_category_folder(category, title, description)
            wr_dir = _ensure_safe_subdir(session_dir, session_dir / "02_Challenge_Writeups")
            bucket_dir = _ensure_safe_subdir(wr_dir, wr_dir / bucket_folder)
            by_cat_dir = _ensure_safe_subdir(wr_dir, wr_dir / "By_Category")
            cat_dir = _ensure_safe_subdir(by_cat_dir, by_cat_dir / cat_folder)
            base_stem = (
                f"{safe_chal_id.upper()}_{safe_agent}"
                if _LAB_FILENAME_RX.match(safe_chal_id)
                else (
                    f"{safe_chal_id}_{safe_agent}"
                    if safe_chal_id.upper().startswith("FLAG-")
                    else f"Challenge{cnum:03d}_{safe_agent}"
                )
            )
            if existing_idx is not None and prev_report_rel:
                base_name = Path(prev_report_rel).name
            else:
                base_name = f"{base_stem}.md"
                suffix = 2
                while (bucket_dir / base_name).exists():
                    base_name = f"{base_stem}_Report{suffix:02d}.md"
                    suffix += 1
            md_path = bucket_dir / base_name
            md_name = f"02_Challenge_Writeups/{bucket_folder}/{base_name}"
            cat_path = cat_dir / base_name
            cat_rel = f"02_Challenge_Writeups/By_Category/{cat_folder}/{base_name}"
        else:
            if existing_idx is not None:
                md_name = prev_report_rel if prev_report_rel else f"Challenge{cnum}_{safe_agent}.md"
                md_path = session_dir / md_name
            else:
                md_name = f"Challenge{cnum}_{safe_agent}.md"
                md_path = session_dir / md_name
                suffix = 2
                while md_path.exists():
                    md_name = f"Challenge{cnum}_{safe_agent}_Report{suffix:02d}.md"
                    md_path = session_dir / md_name
                    suffix += 1

        now = _utc_now()
        recorded_ts = str((platform_receipt or {}).get("recorded_at_utc") or "").strip() or now
        flag_display = _render_flag_display(candidate_flag, eff_disclosure)
        supp_text = _mask_ctf_tokens_in_text(supp_text, candidate_flag, flag_display, eff_disclosure)
        desc_safe = _mask_ctf_tokens_in_text(description.strip(), candidate_flag, flag_display, eff_disclosure)
        meth_safe = _mask_ctf_tokens_in_text(methodology.strip(), candidate_flag, flag_display, eff_disclosure)
        obs_list = [
            _mask_ctf_tokens_in_text(str(o), candidate_flag, flag_display, eff_disclosure)
            for o in (observations or [])
            if str(o).strip()
        ]
        tools_list = [str(t) for t in (tools_used or []) if str(t).strip()]
        cmd_list = [
            _mask_ctf_tokens_in_text(str(c), candidate_flag, flag_display, eff_disclosure)
            for c in (commands_recorded or [])
            if str(c).strip()
        ]
        contrib_list = sorted({str(contributor_id), *[str(a) for a in (contributing_agents or []) if str(a).strip()]})

        # Render all 17 Section-9 fields explicitly (fence-safe code blocks, disclosure masking across ALL fields)
        md_lines = [
            f"# Challenge {cnum}: {title} (`{safe_chal_id}`)",
            "",
            f"- **1. Challenge Identifier and Title:** `{safe_chal_id}` — {title}",
            f"- **2. Challenge Category:** `{category}`",
            f"- **3. Session Name:** `{safe_session}` (`{manifest['session_id']}`)",
            f"- **4. Actual Contributor Identifier:** `{contributor_id}` (contributors: {', '.join(f'`{x}`' for x in contrib_list)})",
            "",
            "## 5. Challenge Description",
            desc_safe if desc_safe else "NOT_RECORDED",
            "",
            "## 6. Recorded Observations",
            *( [f"- {o}" for o in obs_list] if obs_list else ["- NOT_RECORDED"] ),
            "",
            "## 7. Relevant Local Artifact References",
            *(
                [f"- `{ar['path']}` (exists={ar['exists']}, sha256=`{ar['sha256']}`)" for ar in artifact_records]
                if artifact_records
                else ["- NOT_RECORDED"]
            ),
            "",
            "## 8. Recorded Analysis Methodology",
            meth_safe if meth_safe else "NOT_RECORDED",
            "",
            "## 9. Actual Tools Used",
            *( [f"- `{t}`" for t in tools_list] if tools_list else ["- NONE_RECORDED"] ),
            "",
            "## 10. Existing Recorded Commands or Procedures",
            *( [_safe_md_fence(_truncate_balanced("\n".join(cmd_list), 8000), "text")] if cmd_list else ["NOT_RECORDED"] ),
            "",
            "## 11. Supporting Output and Evidence",
            *( [_safe_md_fence(_truncate_balanced(supp_text, 8000), "text")] if supp_text else ["NOT_RECORDED"] ),
            "",
            "## 12. Recorded Flag Value (Subject to Disclosure Settings)",
            f"- **Disclosure Mode:** `{eff_disclosure}`",
            f"- **Flag Value:** `{flag_display}`",
            f"- **Distinction:** Candidate/Unverified vs Verified vs Platform-Accepted — `{verification['status']}`",
            "",
            "## 13. Evidence Hashes (SHA-256)",
            f"- **Flag SHA-256:** `{verification['flag_sha256'] or 'NOT_APPLICABLE'}`",
            f"- **Supporting Output SHA-256:** `{supp_sha}`",
            *( [f"- **Artifact SHA-256:** `{h}`" for h in artifact_hashes] if artifact_hashes else ["- **Artifact SHA-256:** `NOT_RECORDED`"] ),
            "",
            "## 14. Independent Verification Outcome",
            f"- **Canonical Status:** `{verification['status']}`",
            f"- **Independent Verifier:** `{verifier_id}` (anti_self_approval={verification['checks']['anti_self_approval_passed']})",
            f"- **Format Valid:** `{verification['checks']['format_valid']}` (note: format alone is NOT proof of correctness)",
            f"- **Expected Hash Match:** `{verification['checks']['expected_sha256_matched']}`",
            f"- **Fixture Proof Verified:** `{verification['checks']['fixture_proof_verified']}`",
            f"- **Platform Receipt Accepted:** `{verification['checks']['platform_receipt_accepted']}`",
            *[f"- Reason: {r}" for r in verification["reasons"]],
            "",
            "## 15. Known Limitations",
            limitations.strip() if limitations.strip() else "None recorded beyond documented execution boundaries.",
            "",
            "## 16. Submission Status",
            f"- **Submission Status:** `{verification['submission_status']}`",
            "",
            "## 17. Timestamp and Provenance",
            f"- **Recorded At (UTC):** `{recorded_ts}`",
            f"- **Provenance Source:** `{provenance_source or 'native_hybrid_strix_ctf_session'}`",
            f"- **Model Used:** `{model_used or 'deterministic_local'}` | **Tokens Used:** `{int(tokens_used)}`",
            f"- **Knowledge References:** {', '.join(f'`{k}`' for k in (kb_references or [])) if kb_references else 'NONE_RECORDED'}",
            "",
        ]
        md_content = "\n".join(md_lines)
        _atomic_write_text(md_path, md_content, mode=0o600)
        if cat_path is not None:
            _atomic_write_text(cat_path, md_content, mode=0o600)
        if is_grouped and existing_idx is not None:
            s_root = session_dir.resolve()
            for old_rel, new_rel in ((prev_report_rel, md_name), (prev_category_rel, cat_rel)):
                if old_rel and old_rel != new_rel:
                    old_p = session_dir / old_rel
                    try:
                        if old_p.is_file() and not old_p.is_symlink() and s_root in old_p.resolve().parents:
                            old_p.unlink(missing_ok=True)
                            if old_p.parent.name and old_p.parent.parent.name == "By_Category":
                                if not any(old_p.parent.iterdir()):
                                    old_p.parent.rmdir()
                    except OSError:
                        pass
        md_sha = _sha256_file(md_path)

        record = {
            "challenge_number": cnum,
            "challenge_id": safe_chal_id,
            "title": title,
            "category": category,
            "contributor_id": contributor_id,
            "contributing_agents": contrib_list,
            "verifier_id": verifier_id,
            "verification_status": verification["status"],
            "verification": verification,
            "submission_status": verification["submission_status"],
            "disclosure_mode": eff_disclosure,
            "flag_display": flag_display,
            "flag_sha256": verification["flag_sha256"],
            "supporting_output_sha256": supp_sha,
            "report_file": md_name,
            "report_basename": md_path.name,
            "report_sha256": md_sha,
            **(
                {
                    "category_file": cat_rel,
                    "status_bucket": bucket_folder,
                    "category_folder": cat_folder,
                }
                if is_grouped
                else {}
            ),
            "tools_used": tools_list,
            "kb_references": list(kb_references or []),
            "local_artifacts": artifact_records,
            "model_used": model_used or "deterministic_local",
            "tokens_used": int(tokens_used),
            "recorded_at_utc": now,
            "provenance_source": provenance_source or "native_hybrid_strix_ctf_session",
            **({"canonical_key": canonical_key} if canonical_key else {}),
        }
        if existing_idx is not None:
            manifest["challenges"][existing_idx] = record
        else:
            manifest.setdefault("challenges", []).append(record)
        self._save_manifest(session_dir, manifest)
        self._append_log(
            session_dir,
            f"[{now}] challenge_{'updated' if existing_idx is not None else 'recorded'} num={cnum} id={safe_chal_id} agent={safe_agent} "
            f"status={verification['status']} report={md_name} sha256={md_sha[:16]}",
        )
        return record

    def update_or_record_challenge_finding(self, **kwargs: Any) -> dict[str, Any]:
        """Update an existing canonical challenge report in-place or append a new numbered report."""
        kwargs["overwrite_existing"] = True
        return self.record_challenge_finding(**kwargs)

    def mark_interrupted(self, session_name: str, *, reason: str = "Operator interruption or shutdown") -> dict[str, Any]:
        """Recoverable interruption handler: marks session & any in-flight entries INTERRUPTED without losing data."""
        safe_session = sanitize_identifier(session_name, kind="session")
        session_dir = self.phase_root / safe_session
        manifest = self._load_manifest(session_dir)
        manifest["status"] = "INTERRUPTED"
        manifest["interruption_reason"] = reason[:300]
        now = _utc_now()
        manifest["interrupted_at_utc"] = now
        for ch in manifest.get("challenges") or []:
            if ch.get("verification_status") in ("", "PENDING", "RUNNING"):
                ch["verification_status"] = "INTERRUPTED"
        self._save_manifest(session_dir, manifest)
        self._append_log(session_dir, f"[{now}] session_interrupted reason={reason[:160]}")
        return manifest

    @staticmethod
    def _md_cell(val: Any) -> str:
        return re.sub(r"[\r\n]+", " ", str(val if val is not None else "")).replace("|", "\\|").strip()

    def export_session_reports(self, session_name: str) -> dict[str, Any]:
        """Generate `Session_Summary.md`, `Session_Report.html`, and `Session_Report.pdf`, updating `Evidence_Manifest.json`."""
        safe_session = sanitize_identifier(session_name, kind="session")
        session_dir = self.phase_root / safe_session
        manifest = self._load_manifest(session_dir)
        chals = manifest.get("challenges") or []
        now = _utc_now()

        counts: dict[str, int] = {s: 0 for s in VERIFICATION_STATES_7}
        bucket_counts: dict[str, int] = {"Solved_Verified": 0, "Candidate_Flags": 0, "Unsolved_Or_In_Progress": 0}
        cat_counts: dict[str, int] = {}
        sum_chal_tokens = 0
        for ch in chals:
            st = str(ch.get("verification_status") or "UNSOLVED")
            counts[st] = counts.get(st, 0) + 1
            sum_chal_tokens += int(ch.get("tokens_used") or 0)
            bk = str(ch.get("status_bucket") or _status_bucket_folder(st, bool(ch.get("flag_sha256"))))
            bucket_counts[bk] = bucket_counts.get(bk, 0) + 1
            cf = str(ch.get("category_folder") or _classify_challenge_category_folder(str(ch.get("category") or ""), str(ch.get("title") or ""), ""))
            cat_counts[cf] = cat_counts.get(cf, 0) + 1
        total_tokens = max(sum_chal_tokens, int(manifest.get("session_tokens_used") or 0))

        is_grouped = manifest.get("layout_mode") == "grouped"
        rep_dir = _ensure_safe_subdir(session_dir, session_dir / "01_Summary_Reports") if is_grouped else session_dir
        link_prefix = "../" if is_grouped else ""
        rep_rel_prefix = "01_Summary_Reports/" if is_grouped else ""

        # 1. Session_Summary.md
        sum_lines = [
            f"# {APP_NAME} ({TECHNICAL_ID} / {APP_VERSION}) Session Summary — `{safe_session}`",
            "",
            f"- **Product:** `{APP_NAME}` | **Technical ID:** `{TECHNICAL_ID}` | **Version:** `{APP_VERSION}`",
            f"- **Session ID:** `{manifest['session_id']}`",
            f"- **Release:** `{manifest['phase_num']}`",
            f"- **Session Status:** `{manifest.get('status', 'ACTIVE')}`",
            f"- **Layout Mode:** `{manifest.get('layout_mode', 'flat')}`",
            f"- **Disclosure Mode:** `{manifest.get('disclosure_mode', 'masked')}`",
            f"- **Generated (UTC):** `{now}`",
            f"- **Total Challenges Recorded:** `{len(chals)}` | **Total Tokens Used:** `{total_tokens}`",
            "",
            "## Verification Status Counts (Canonical 7-State Model)",
            "",
            "| Status | Count |",
            "|---|---:|",
            *[f"| `{st}` | {counts.get(st, 0)} |" for st in VERIFICATION_STATES_7],
            "",
            *(
                [
                    "## Category Breakdown",
                    "",
                    "| Category Folder | Count |",
                    "|---|---:|",
                    *[f"| `{cf}` | {cnt} |" for cf, cnt in sorted(cat_counts.items(), key=lambda kv: (-kv[1], kv[0]))],
                    "",
                    "## Folder Structure",
                    "",
                    f"- `01_Summary_Reports/` — Executive summary reports (`Session_Summary.md`, `Session_Report.html`, `Session_Report.pdf`)",
                    f"- `02_Challenge_Writeups/Solved_Verified/` — Independently verified solves ({bucket_counts.get('Solved_Verified', 0)})",
                    f"- `02_Challenge_Writeups/Candidate_Flags/` — Candidate / unverified flags ({bucket_counts.get('Candidate_Flags', 0)})",
                    f"- `02_Challenge_Writeups/Unsolved_Or_In_Progress/` — Unsolved or pending findings ({bucket_counts.get('Unsolved_Or_In_Progress', 0)})",
                    f"- `02_Challenge_Writeups/By_Category/` — Category-grouped mirrors across {len(cat_counts)} folder(s)",
                    "- `03_Notes_And_Raw_Findings/` — Live `NOTES.md`, `TODOS.md`, `THREAT_MODEL.md`, `raw_vulnerabilities/`",
                    "- `04_Enterprise_Audit_Exports/` — Optional Enterprise VAPT reports (when exported)",
                    "- `evidence/` — `Evidence_Manifest.json` & hash-chained `verification_ledger.jsonl`",
                    "- `Logs/` — `run.json`, `strix.log`, `coverage.json`, `findings.sarif`, `vulnerabilities.json`",
                    "",
                ]
                if is_grouped
                else []
            ),
            "## Recorded Challenges",
            "",
            "| # | Challenge ID | Title | Category | Contributor | Verifier | Status | Flag (Policy) | Report |",
            "|---:|---|---|---|---|---|---|---|---|",
            *[
                f"| {c['challenge_number']} | `{self._md_cell(c['challenge_id'])}` | {self._md_cell(c['title'])} | `{self._md_cell(c.get('category_folder') or c['category'])}` | `{self._md_cell(c['contributor_id'])}` | `{self._md_cell(c['verifier_id'])}` | `{self._md_cell(c['verification_status'])}` | `{self._md_cell(c['flag_display'])}` | [{self._md_cell(c.get('report_basename') or Path(c['report_file']).name)}]({link_prefix}{c['report_file']}) |"
                for c in chals
            ],
            "",
            "## Evidence Files",
            "",
            *(
                [f"- `{ef['relative_path']}` (sha256=`{ef['sha256']}`, {ef['size_bytes']} bytes)" for ef in (manifest.get("evidence_files") or [])]
                if manifest.get("evidence_files")
                else ["- No standalone copied evidence files recorded yet."]
            ),
            "",
        ]
        summary_md = "\n".join(sum_lines)
        sum_path = rep_dir / "Session_Summary.md"
        _atomic_write_text(sum_path, summary_md, mode=0o600)

        # 2. Session_Report.html
        rows_html = []
        for c in chals:
            st = str(c.get("verification_status") or "UNSOLVED")
            badge_cls = (
                "ok" if st == "SOLVED_VERIFIED"
                else ("warn" if st in ("FLAG_FOUND_UNSUBMITTED", "PARTIALLY_SOLVED") else "bad")
            )
            rows_html.append(
                "<tr>"
                f"<td>{int(c['challenge_number'])}</td>"
                f"<td><code>{html.escape(str(c['challenge_id']))}</code></td>"
                f"<td>{html.escape(str(c['title']))}</td>"
                f"<td>{html.escape(str(c.get('category_folder') or c['category']))}</td>"
                f"<td><code>{html.escape(str(c['contributor_id']))}</code></td>"
                f"<td><code>{html.escape(str(c['verifier_id']))}</code></td>"
                f"<td><span class='badge {badge_cls}'>{html.escape(st)}</span></td>"
                f"<td><code>{html.escape(str(c['flag_display']))}</code></td>"
                f"<td><code>{html.escape(str(c.get('flag_sha256') or 'N/A')[:16])}</code></td>"
                "</tr>"
            )
        cat_rows_html = "".join(
            f"<tr><td><code>{html.escape(cf)}</code></td><td>{cnt}</td></tr>"
            for cf, cnt in sorted(cat_counts.items(), key=lambda kv: (-kv[1], kv[0]))
        )
        cat_section_html = (
            f"<h2>Category Breakdown</h2><table style='max-width:460px;margin-bottom:20px;'>"
            f"<thead><tr><th>Category Folder</th><th>Count</th></tr></thead>"
            f"<tbody>{cat_rows_html or '<tr><td colspan=\"2\">No challenges recorded yet.</td></tr>'}</tbody></table>"
            if is_grouped
            else ""
        )
        status_cards = "".join(
            f"<div class='card'><div class='lbl'>{html.escape(st)}</div><div class='val'>{counts.get(st, 0)}</div></div>"
            for st in VERIFICATION_STATES_7
        )
        html_doc = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>{html.escape(APP_NAME)} Session Report — {html.escape(safe_session)}</title>
<style>
  body {{ font-family: DejaVu Sans, Arial, sans-serif; margin: 24px; color: #16202a; background: #f7f9fc; }}
  h1 {{ margin-bottom: 4px; color: #0b2545; }}
  .meta {{ color: #475569; font-size: 13px; margin-bottom: 18px; }}
  .grid {{ display: flex; flex-wrap: wrap; gap: 10px; margin-bottom: 20px; }}
  .card {{ background: #ffffff; border: 1px solid #d7e0ea; border-radius: 6px; padding: 10px 14px; min-width: 140px; }}
  .lbl {{ font-size: 10px; color: #475569; letter-spacing: 0.4px; }}
  .val {{ font-size: 20px; font-weight: bold; color: #0b2545; }}
  table {{ width: 100%; border-collapse: collapse; background: #fff; font-size: 12px; }}
  th, td {{ border: 1px solid #d7e0ea; padding: 7px 8px; text-align: left; vertical-align: top; }}
  th {{ background: #0b2545; color: #fff; }}
  .badge {{ padding: 2px 6px; border-radius: 4px; font-size: 10px; font-weight: bold; }}
  .ok {{ background: #dcfce7; color: #166534; }}
  .warn {{ background: #fef3c7; color: #92400e; }}
  .bad {{ background: #fee2e2; color: #991b1b; }}
  code {{ font-family: DejaVu Sans Mono, monospace; font-size: 11px; }}
</style>
</head>
<body>
  <h1>{html.escape(APP_NAME)} — Session Report: {html.escape(safe_session)}</h1>
  <div class="meta">
    Product: <code>{html.escape(TECHNICAL_ID)}</code> ({html.escape(APP_VERSION)}) |
    Session ID: <code>{html.escape(str(manifest['session_id']))}</code> |
    Phase: <code>{html.escape(str(manifest['phase_num']))}</code> |
    Status: <code>{html.escape(str(manifest.get('status', 'ACTIVE')))}</code> |
    Disclosure: <code>{html.escape(str(manifest.get('disclosure_mode', 'masked')))}</code> |
    Generated: <code>{html.escape(now)}</code> |
    Tokens: <code>{total_tokens}</code>
  </div>
  <div class="grid">{status_cards}</div>
  {cat_section_html}
  <h2>Recorded Challenges ({len(chals)})</h2>
  <table>
    <thead><tr><th>#</th><th>ID</th><th>Title</th><th>Category</th><th>Contributor</th><th>Verifier</th><th>7-State Verdict</th><th>Flag (Policy)</th><th>Flag SHA-256</th></tr></thead>
    <tbody>{''.join(rows_html) if rows_html else '<tr><td colspan="9">No challenges recorded yet.</td></tr>'}</tbody>
  </table>
  <p class="meta" style="margin-top:18px;">Note: Format-only flag matches are NEVER marked SOLVED_VERIFIED. All entries reflect recorded execution evidence only.</p>
</body>
</html>
"""
        html_path = rep_dir / "Session_Report.html"
        _atomic_write_text(html_path, html_doc, mode=0o600)

        # 3. Session_Report.pdf
        pdf_path = rep_dir / "Session_Report.pdf"
        fallback_lines = [
            f"{APP_NAME} ({TECHNICAL_ID} {APP_VERSION}) Session Report: {safe_session}",
            f"Session ID: {manifest['session_id']} | Phase: {manifest['phase_num']} | Generated: {now}",
            f"Total Challenges: {len(chals)} | Tokens: {total_tokens}",
            *[f"Status {st}: {counts.get(st, 0)}" for st in VERIFICATION_STATES_7],
            "---",
            *[
                f"#{c['challenge_number']} {c['challenge_id']} | {c['title']} | {c.get('category_folder') or c['category']} | {c['verification_status']} | {c['contributor_id']}"
                for c in chals
            ],
        ]
        try:
            pdf_meta = _render_pdf_from_html(html_doc, pdf_path, fallback_lines)
        except Exception as exc:
            pdf_meta = {
                "engine": "unavailable",
                "bytes": 0,
                "header_valid": False,
                "sha256": "",
                "error": str(exc)[:200],
            }

        manifest["reports"] = {
            "generated_at_utc": now,
            "challenge_count": len(chals),
            "summary_md": {"file": f"{rep_rel_prefix}Session_Summary.md", "sha256": _sha256_file(sum_path)},
            "report_html": {"file": f"{rep_rel_prefix}Session_Report.html", "sha256": _sha256_file(html_path)},
            "report_pdf": {"file": f"{rep_rel_prefix}Session_Report.pdf", **pdf_meta},
        }
        self._save_manifest(session_dir, manifest)
        self._append_log(session_dir, f"[{now}] reports_exported pdf_engine={pdf_meta['engine']} pdf_bytes={pdf_meta['bytes']}")
        return {
            "session_dir": str(session_dir),
            "summary_md": str(sum_path),
            "report_html": str(html_path),
            "report_pdf": str(pdf_path),
            "manifest_json": str(self._manifest_path(session_dir, manifest)),
            "pdf_meta": pdf_meta,
            "status_counts": counts,
        }


def record_run_session_binding(run_name: str, session_name: str, *, strix_home: str | Path | None = None) -> None:
    """Atomically record `<run_name> -> <session_name>` under `<STRIX_CTF_HOME>/run/ctf_session_bindings.json` (0600)."""
    from strix_paths import get_strix_home

    rn = str(run_name or "").strip()
    if not rn or not session_name:
        return
    try:
        sn = sanitize_identifier(session_name, kind="session")
    except ValueError:
        return
    home = Path(strix_home).expanduser().resolve() if strix_home is not None else get_strix_home()
    run_dir = home / "run"
    run_dir.mkdir(parents=True, exist_ok=True)
    bpath = run_dir / "ctf_session_bindings.json"
    if bpath.is_symlink():
        return
    cur: dict[str, Any] = {}
    if bpath.is_file():
        try:
            loaded = json.loads(bpath.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                cur = loaded
        except Exception:
            cur = {}
    if cur.get(rn) == sn:
        return
    cur[rn] = sn
    _atomic_write_json(bpath, cur, mode=0o600)


def resolve_bound_session_for_run(
    run_name: str,
    *,
    desktop_dir: str | Path | None = None,
    strix_home: str | Path | None = None,
) -> str:
    """Look up the CTF Desktop session bound to `<run_name>` via bindings map or `<phase_root>/*/Logs/run.json`."""
    from strix_paths import get_strix_home

    rn = str(run_name or "").strip()
    if not rn:
        return ""
    home = Path(strix_home).expanduser().resolve() if strix_home is not None else get_strix_home()
    mgr = CTFSessionDocumentationManager(desktop_dir=desktop_dir)

    bpath = home / "run" / "ctf_session_bindings.json"
    if bpath.is_file() and not bpath.is_symlink():
        try:
            cur = json.loads(bpath.read_text(encoding="utf-8"))
            if isinstance(cur, dict):
                cand = str(cur.get(rn) or "").strip()
                if cand:
                    safe_cand = sanitize_identifier(cand, kind="session")
                    sdir = mgr.phase_root / safe_cand
                    if sdir.is_dir() and not sdir.is_symlink():
                        return safe_cand
        except Exception:
            pass

    if mgr.phase_root.is_dir():
        for child in sorted(mgr.phase_root.iterdir()):
            if not child.is_dir() or child.is_symlink():
                continue
            rj = child / "Logs" / "run.json"
            if not rj.is_file() or rj.is_symlink():
                continue
            try:
                meta = json.loads(rj.read_text(encoding="utf-8", errors="ignore"))
                if str(meta.get("run_name") or "").strip() == rn:
                    return sanitize_identifier(child.name, kind="session")
            except Exception:
                continue
    return ""
