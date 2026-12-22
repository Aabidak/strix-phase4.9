"""
Hybrid STRIX Phase 7.1 / v8.0 5-Hour Sprint — Read-Only Application Understanding & Architecture Intelligence.

Deterministic, non-executing, read-only static analyzer for OWNED local source repositories.
Zero active reconnaissance, zero target discovery, zero untrusted code execution.

Covers:
  - Python (single-pass AST + opt-in bounded Astroid with guaranteed `MANAGER.clear_cache()`)
  - JavaScript & TypeScript (`.js/.jsx/.mjs/.cjs/.ts/.tsx`, `tsconfig.json`, Express/Fastify/NestJS/Next.js)
  - Java (`.java`, `pom.xml`, `build.gradle(.kts)`, Spring/JAX-RS, `@PreAuthorize`/`@Secured`, JPA `@Entity`/records)
  - Go (`.go`, `go.mod`, `net/http`/Gin/Echo/Fiber/Chi routes & structs)
  - SQL (comment-immune `CREATE TABLE`), OpenAPI 3.0/3.1 & Swagger 2.0 (YAML/JSON, `$ref`, webhooks, OWASP lint)
  - Config structures (`.ini/.cfg`, `.toml`, `.env.example`, `.properties`, `Dockerfile`, `tsconfig.json` — keys only, values redacted)
  - Multi-language NetworkX module dependency graph, cycle detection, exact `source_file` + `line_number` citations,
    and explicit relationship provenance (`documented` | `inferred` | `unknown`).
"""
from __future__ import annotations

import ast
import configparser
import json
import re
import tomllib
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import yaml

SKIP_DIRS = {
    ".git", ".hg", ".svn", "node_modules", "__pycache__", ".venv", "venv",
    "tools-venv", "dist", "build", ".mypy_cache", ".pytest_cache", ".ruff_cache",
    "coverage", "vendor", "backups", ".next", "target",
}

EXT_TO_LANG = {
    ".py": "Python",
    ".js": "JavaScript",
    ".mjs": "JavaScript",
    ".cjs": "JavaScript",
    ".jsx": "JavaScript",
    ".ts": "TypeScript",
    ".tsx": "TypeScript",
    ".java": "Java",
    ".kt": "Kotlin",
    ".go": "Go",
    ".rb": "Ruby",
    ".php": "PHP",
    ".rs": "Rust",
    ".c": "C",
    ".cpp": "C++",
    ".h": "C/C++ Header",
    ".sql": "SQL",
    ".yaml": "YAML",
    ".yml": "YAML",
    ".json": "JSON",
    ".toml": "TOML",
    ".xml": "XML",
    ".gradle": "Gradle",
    ".kts": "Kotlin/Gradle",
    ".sh": "Shell",
    ".html": "HTML",
    ".css": "CSS",
}

ANALYZED_CODE_EXTS = {
    ".py", ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx",
    ".java", ".go", ".sql", ".yaml", ".yml", ".json", ".toml", ".xml", ".gradle", ".kts",
}

NON_CODE_SKIP_UNSUPPORTED_EXTS = {
    ".md", ".txt", ".rst", ".csv", ".ini", ".cfg", ".env", ".properties",
    ".lock", ".service", ".gitignore", ".png", ".jpg", ".jpeg", ".gif",
    ".webp", ".svg", ".pdf", ".ico", ".woff", ".woff2", ".ttf", ".map",
    ".html", ".css", ".sh", ".example",
}

SENSITIVE_QUERY_PARAM_RE = re.compile(
    r"(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|session|jwt|auth|credit|ssn)",
    re.I,
)

AUTH_DECORATOR_KEYWORDS = (
    "login_required", "requires_auth", "require_auth", "require_permission",
    "require_role", "permission_required", "roles_required", "jwt_required",
    "auth_required", "authenticated", "security", "rbac", "authorize",
    "preauthorize", "postauthorize", "secured", "rolesallowed", "useguards",
)

AUTH_DEPENDS_KEYWORDS = (
    "auth", "user", "session", "token", "jwt", "oauth", "rbac", "perm",
    "role", "admin", "guard", "security", "bearer", "api_key", "apikey",
    "principal", "identity", "scope", "login", "verify", "acl", "policy",
)

AUTHZ_CALL_KEYWORDS = (
    "check_permission", "has_permission", "authorize", "verify_role", "require_role",
    "require_permission", "is_authorized", "enforce_rbac", "resolve_allowed_projects",
    "check_project_scope", "verify_token", "verify_session", "current_user",
)

SQL_SINK_CALLS = {"execute", "executemany", "executescript", "raw", "cursor"}
EXEC_SINK_CALLS = {"system", "popen", "Popen", "run", "call", "check_output", "check_call", "eval", "exec"}
HTTP_SINK_CALLS = {"urlopen", "get", "post", "put", "delete", "request", "fetch"}

ORM_MODEL_BASE_LEAVES = frozenset({
    "BaseModel", "DeclarativeBase", "Base", "SQLModel", "Model",
    "Document", "TypedDict", "NamedTuple", "Schema",
})

# Ecosystem-scoped framework catalog: (ecosystem, exact_or_prefix_pkg, match_mode) -> (framework_name, language)
ECOSYSTEM_FRAMEWORK_RULES: tuple[tuple[str, str, str, str, str], ...] = (
    ("PyPI", "fastapi", "exact", "FastAPI", "Python"),
    ("PyPI", "flask", "exact", "Flask", "Python"),
    ("PyPI", "django", "exact", "Django", "Python"),
    ("PyPI", "starlette", "exact", "Starlette", "Python"),
    ("PyPI", "sqlalchemy", "exact", "SQLAlchemy", "Python"),
    ("PyPI", "pydantic", "exact", "Pydantic", "Python"),
    ("PyPI", "aiohttp", "exact", "aiohttp", "Python"),
    ("PyPI", "tornado", "exact", "Tornado", "Python"),
    ("PyPI", "sanic", "exact", "Sanic", "Python"),
    ("PyPI", "litestar", "exact", "Litestar", "Python"),
    ("PyPI", "celery", "exact", "Celery", "Python"),
    ("npm", "express", "exact", "Express", "JavaScript/TypeScript"),
    ("npm", "fastify", "exact", "Fastify", "JavaScript/TypeScript"),
    ("npm", "@nestjs/core", "exact", "NestJS", "TypeScript"),
    ("npm", "@nestjs/common", "exact", "NestJS", "TypeScript"),
    ("npm", "next", "exact", "Next.js", "TypeScript"),
    ("npm", "react", "exact", "React", "JavaScript/TypeScript"),
    ("npm", "koa", "exact", "Koa", "JavaScript/TypeScript"),
    ("npm", "hono", "exact", "Hono", "TypeScript"),
    ("npm", "typeorm", "exact", "TypeORM", "TypeScript"),
    ("npm", "@prisma/client", "exact", "Prisma", "TypeScript"),
    ("npm", "prisma", "exact", "Prisma", "TypeScript"),
    ("Maven", "spring-boot", "prefix_artifact", "Spring Boot", "Java"),
    ("Maven", "spring-security", "prefix_artifact", "Spring Security", "Java"),
    ("Maven", "jersey-", "prefix_artifact", "JAX-RS/Jersey", "Java"),
    ("Maven", "jakarta.ws.rs", "prefix_group", "JAX-RS", "Java"),
    ("Maven", "javax.ws.rs", "prefix_group", "JAX-RS", "Java"),
    ("Maven", "io.quarkus", "prefix_group", "Quarkus", "Java"),
    ("Maven", "io.micronaut", "prefix_group", "Micronaut", "Java"),
    ("Maven", "hibernate-", "prefix_artifact", "Hibernate/JPA", "Java"),
    ("Gradle", "spring-boot", "prefix_artifact", "Spring Boot", "Java"),
    ("Gradle", "spring-security", "prefix_artifact", "Spring Security", "Java"),
    ("Gradle", "jakarta.ws.rs", "prefix_group", "JAX-RS", "Java"),
    ("Gradle", "io.quarkus", "prefix_group", "Quarkus", "Java"),
    ("Gradle", "io.micronaut", "prefix_group", "Micronaut", "Java"),
    ("Gradle", "hibernate-", "prefix_artifact", "Hibernate/JPA", "Java"),
    ("Go", "github.com/gin-gonic/gin", "prefix", "Gin", "Go"),
    ("Go", "github.com/labstack/echo", "prefix", "Echo", "Go"),
    ("Go", "github.com/gofiber/fiber", "prefix", "Fiber", "Go"),
    ("Go", "github.com/go-chi/chi", "prefix", "Chi", "Go"),
    ("Go", "github.com/gorilla/mux", "prefix", "Gorilla Mux", "Go"),
    ("Go", "gorm.io/gorm", "prefix", "GORM", "Go"),
)


@dataclass
class ApplicationArchitectureReport:
    root_path: str
    files_scanned: int
    languages: dict[str, int]
    frameworks: list[dict[str, Any]]
    dependencies: list[dict[str, Any]]
    modules: list[dict[str, Any]]
    module_dependency_graph: dict[str, Any]
    routes: list[dict[str, Any]]
    openapi_specs: list[dict[str, Any]]
    openapi_alignment: dict[str, Any]
    openapi_lint_findings: list[dict[str, Any]]
    data_models: list[dict[str, Any]]
    configuration_architecture: dict[str, Any]
    authentication_architecture: dict[str, Any]
    authorization_architecture: dict[str, Any]
    source_to_sink_observations: list[dict[str, Any]]
    component_relationships: list[dict[str, Any]]
    read_only_guarantee: bool = True
    structural_observations_are_not_confirmed_vulnerabilities: bool = True
    syntax_errors: list[dict[str, Any]] = field(default_factory=list)
    duplicate_definitions: list[dict[str, Any]] = field(default_factory=list)
    missing_local_references: list[dict[str, Any]] = field(default_factory=list)
    unsupported_languages: list[dict[str, Any]] = field(default_factory=list)
    relationship_provenance_summary: dict[str, int] = field(default_factory=dict)
    files_truncated: bool = False
    total_files_discovered: int = 0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _iter_repo_files(root: Path, max_files: int = 400) -> tuple[list[Path], int, bool]:
    """Iterate owned repo files safely: skip symlinks and paths resolving outside root (CWE-59/CWE-22)."""
    out: list[Path] = []
    discovered = 0
    truncated = False
    if not root.exists():
        return out, 0, False
    resolved_root = root.resolve()
    for p in sorted(root.rglob("*")):
        try:
            rel_parts = p.relative_to(root).parts
        except ValueError:
            continue
        if any(part in SKIP_DIRS or part.startswith("backup-") for part in rel_parts):
            continue
        if p.is_symlink():
            continue
        if not p.is_file():
            continue
        try:
            if not p.resolve().is_relative_to(resolved_root):
                continue
        except OSError:
            continue
        discovered += 1
        if len(out) < max_files:
            out.append(p)
        else:
            truncated = True
    return out, discovered, truncated


def _safe_read_text(p: Path, max_bytes: int = 512_000) -> tuple[str, bool]:
    """Bounded streaming file reader (never allocates full binary/giant file in RAM)."""
    try:
        with p.open("rb") as fh:
            raw = fh.read(max_bytes + 1)
        truncated = len(raw) > max_bytes
        if truncated:
            raw = raw[:max_bytes]
        if b"\x00" in raw[:4096]:
            return "", False
        return raw.decode("utf-8", errors="replace"), truncated
    except Exception:
        return "", False


def _strip_c_style_comments(text: str) -> str:
    """
    String/template-literal-aware, newline-preserving comment stripper for JS/TS/Java/Go/JSONC.
    Preserves `https://...` URLs inside strings and preserves exact 1-based line numbers.
    """
    out: list[str] = []
    n = len(text)
    i = 0
    in_str: str | None = None
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_str is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'", "`"):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i < n:
                if text[i] == "\n":
                    out.append("\n")
                    i += 1
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    i += 2
                    break
                else:
                    i += 1
            out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _strip_sql_comments(text: str) -> str:
    """String-literal-aware, newline-preserving SQL comment stripper (`-- ...` and `/* ... */`)."""
    out: list[str] = []
    n = len(text)
    i = 0
    in_str: str | None = None
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if in_str is not None:
            out.append(ch)
            if ch == in_str:
                if nxt == in_str:
                    out.append(nxt)
                    i += 2
                    continue
                in_str = None
            i += 1
            continue
        if ch in ("'", '"'):
            in_str = ch
            out.append(ch)
            i += 1
            continue
        if ch == "-" and nxt == "-":
            i += 2
            while i < n and text[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i < n:
                if text[i] == "\n":
                    out.append("\n")
                    i += 1
                elif text[i] == "*" and i + 1 < n and text[i + 1] == "/":
                    i += 2
                    break
                else:
                    i += 1
            out.append(" ")
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _extract_balanced_span(text: str, open_idx: int, open_ch: str = "(", close_ch: str = ")") -> str:
    """Extract balanced delimiter span starting at `open_idx` (string-aware)."""
    n = len(text)
    if open_idx < 0 or open_idx >= n or text[open_idx] != open_ch:
        return ""
    depth = 0
    in_str: str | None = None
    i = open_idx
    while i < n:
        ch = text[i]
        if in_str is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == in_str:
                in_str = None
            i += 1
            continue
        if ch in ('"', "'", "`"):
            in_str = ch
            i += 1
            continue
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return text[open_idx: i + 1]
        i += 1
    return text[open_idx: min(n, open_idx + 400)]


def _normalize_route_path(prefix: str, path: str) -> str:
    p1 = (prefix or "").strip()
    p2 = (path or "").strip()
    joined = (p1.rstrip("/") + "/" + p2.lstrip("/")) if (p1 and p2) else (p1 or p2 or "/")
    joined = re.sub(r"/+", "/", joined)
    if not joined.startswith("/"):
        joined = "/" + joined
    return joined


def _canonical_path_for_alignment(path: str) -> str:
    s = re.sub(r"<(?:[a-zA-Z_]+:)?([a-zA-Z_][a-zA-Z0-9_]*)>", r"{\1}", path)
    s = re.sub(r":([a-zA-Z_][a-zA-Z0-9_]*)", r"{\1}", s)
    s = re.sub(r"\[(?:\.\.\.)?([a-zA-Z_][a-zA-Z0-9_]*)\]", r"{\1}", s)
    s = re.sub(r"\{[^}]+\}", "{param}", s)
    return s.rstrip("/") or "/"


def _dotted_name(node: ast.AST | None) -> str:
    if node is None:
        return ""
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = _dotted_name(node.value)
        return f"{base}.{node.attr}" if base else node.attr
    if isinstance(node, ast.Call):
        return _dotted_name(node.func)
    if isinstance(node, ast.Subscript):
        return _dotted_name(node.value)
    return ""


def _unparse_type(node: ast.AST | None) -> str:
    if node is None:
        return "Any"
    try:
        return ast.unparse(node)[:80]
    except Exception:
        return _dotted_name(node) or "Any"


def _const_str(node: ast.AST | None) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _is_auth_dependency(dep_name: str, is_security_call: bool) -> bool:
    if is_security_call:
        return True
    low = (dep_name or "").lower()
    return any(k in low for k in AUTH_DEPENDS_KEYWORDS)


def _is_dynamic_sql_arg(node: ast.AST) -> bool:
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.BinOp) and isinstance(node.op, (ast.Add, ast.Mod)):
        return True
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format":
        return True
    return False


def _has_shell_true(call: ast.Call) -> bool:
    for kw in call.keywords:
        if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
            return True
    return False


class _PyAstAnalyzer(ast.NodeVisitor):
    """Single-pass Python AST visitor eliminating quadratic `ast.walk` double-counting."""

    def __init__(self, rel: str) -> None:
        self.rel = rel
        self.imports: list[str] = []
        self.import_sites: list[dict[str, Any]] = []
        self.router_prefixes: dict[str, str] = {}
        self.router_frameworks: dict[str, str] = {}
        self.router_deps: dict[str, list[str]] = {}
        self.router_mounts: list[dict[str, Any]] = []
        self.classes: list[dict[str, Any]] = []
        self.functions: list[dict[str, Any]] = []
        self.top_level_symbols: list[tuple[str, int]] = []
        self.data_models: list[dict[str, Any]] = []
        self.routes: list[dict[str, Any]] = []
        self.auth_mechanisms: list[dict[str, Any]] = []
        self.authz_policies: list[dict[str, Any]] = []
        self.sinks: list[dict[str, Any]] = []
        self.security_controls: set[str] = set()
        self._class_stack: list[str] = []
        self._func_stack: list[str] = []
        self._func_authz_calls: dict[int, list[str]] = {}
        self._in_type_checking = False
        self._django_urlpatterns_defined = False
        self._seen_mechs: set[str] = set()

    def _note_mech(self, mech: str, line: int) -> None:
        if mech not in self._seen_mechs:
            self._seen_mechs.add(mech)
            self.auth_mechanisms.append({"mechanism": mech, "file": self.rel, "line": line})

    def _cur_handler(self) -> str:
        return self._func_stack[-1] if self._func_stack else "<module>"

    def visit_If(self, node: ast.If) -> None:
        is_tc = isinstance(node.test, ast.Name) and node.test.id == "TYPE_CHECKING"
        is_tc = is_tc or (isinstance(node.test, ast.Attribute) and node.test.attr == "TYPE_CHECKING")
        if is_tc:
            prev = self._in_type_checking
            self._in_type_checking = True
            for stmt in node.body:
                self.visit(stmt)
            self._in_type_checking = prev
            for stmt in node.orelse:
                self.visit(stmt)
            return
        self.generic_visit(node)

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self.imports.append(alias.name)
            self.import_sites.append({
                "module": alias.name, "names": [], "line_number": node.lineno,
                "is_relative": False, "level": 0,
            })
            low = alias.name.lower()
            if low in ("jwt", "jose", "pyjwt"):
                self._note_mech("JWT / OAuth2 Bearer", node.lineno)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        mod = node.module or ""
        full = ("." * node.level + mod) if node.level > 0 else mod
        names = [a.name for a in node.names if a.name]
        self.imports.append(full)
        self.import_sites.append({
            "module": full, "names": names, "line_number": node.lineno,
            "is_relative": node.level > 0, "level": node.level,
        })
        low_mod = mod.lower()
        low_names = {n.lower() for n in names}
        if "oauth2passwordbearer" in low_names or "httpbearer" in low_names or low_mod in ("jwt", "jose", "fastapi.security"):
            self._note_mech("JWT / OAuth2 Bearer", node.lineno)
        if "ed25519" in low_mod or any("ed25519" in n for n in low_names):
            self._note_mech("Ed25519 Cryptographic Custody", node.lineno)
            self.security_controls.add("Ed25519 Cryptographic Verification")
        if any("rbac" in n for n in low_names) or "rbac" in low_mod:
            self._note_mech("RBAC Policy Engine", node.lineno)

    def visit_Assign(self, node: ast.Assign) -> None:
        for tgt in node.targets:
            if isinstance(tgt, ast.Name) and tgt.id == "urlpatterns":
                self._django_urlpatterns_defined = True
                if isinstance(node.value, (ast.List, ast.Tuple)):
                    for elt in node.value.elts:
                        if isinstance(elt, ast.Call) and _dotted_name(elt.func).split(".")[-1] in ("path", "re_path"):
                            if len(elt.args) >= 2:
                                rp = _const_str(elt.args[0])
                                if rp is not None:
                                    full_path = _normalize_route_path("/", rp)
                                    self.routes.append({
                                        "method": "ANY", "path": full_path,
                                        "canonical_path": _canonical_path_for_alignment(full_path),
                                        "handler": _dotted_name(elt.args[1]) or "django_view",
                                        "file": self.rel, "line": getattr(elt, "lineno", node.lineno),
                                        "framework": "Django", "auth_controls": [],
                                        "authenticated_hint": False, "auth_provenance": "unknown",
                                    })
        if isinstance(node.value, ast.Call):
            fn = _dotted_name(node.value.func)
            leaf = fn.split(".")[-1]
            if leaf in ("APIRouter", "Blueprint", "FastAPI", "Flask"):
                fw = "FastAPI" if leaf in ("APIRouter", "FastAPI") else "Flask"
                pfx = ""
                deps: list[str] = []
                for kw in node.value.keywords:
                    if kw.arg in ("prefix", "url_prefix"):
                        s = _const_str(kw.value)
                        if s:
                            pfx = s
                    elif kw.arg == "dependencies" and isinstance(kw.value, (ast.List, ast.Tuple)):
                        for elt in kw.value.elts:
                            if isinstance(elt, ast.Call):
                                ef = _dotted_name(elt.func)
                                dep_fn = _dotted_name(elt.args[0]) if elt.args else ef
                                if _is_auth_dependency(dep_fn, ef.endswith("Security")):
                                    deps.append(dep_fn)
                            else:
                                dn = _dotted_name(elt)
                                if _is_auth_dependency(dn, False):
                                    deps.append(dn)
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name):
                        self.router_prefixes[tgt.id] = pfx
                        self.router_frameworks[tgt.id] = fw
                        if deps:
                            self.router_deps[tgt.id] = deps
            elif leaf in ("OAuth2PasswordBearer", "HTTPBearer"):
                self._note_mech("JWT / OAuth2 Bearer", node.lineno)
            elif leaf in ("APIKeyHeader", "APIKeyQuery"):
                self._note_mech("API Key / Local Token", node.lineno)
        self.generic_visit(node)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        # Detect AST header assignments like headers["Content-Security-Policy"] = ...
        if isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, str):
            low_k = node.slice.value.lower()
            if low_k == "content-security-policy":
                self.security_controls.add("CSP Header Enforcement")
            elif low_k == "x-api-key":
                self._note_mech("API Key / Local Token", getattr(node, "lineno", 0))
        self.generic_visit(node)

    def visit_Dict(self, node: ast.Dict) -> None:
        for k in node.keys:
            if isinstance(k, ast.Constant) and isinstance(k.value, str):
                low_k = k.value.lower()
                if low_k == "content-security-policy":
                    self.security_controls.add("CSP Header Enforcement")
                elif low_k in ("httponly", "samesite") and any(
                    isinstance(k2, ast.Constant) and isinstance(k2.value, str) and k2.value.lower() in ("httponly", "samesite", "secure")
                    for k2 in node.keys if k2 is not k
                ):
                    self._note_mech("Session Cookie / CSRF", getattr(node, "lineno", 0))
        self.generic_visit(node)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        bases = [_dotted_name(b) for b in node.bases]
        decs = [_dotted_name(d) for d in node.decorator_list]
        fields_list: list[dict[str, str]] = []
        for stmt in node.body:
            if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                fields_list.append({"name": stmt.target.id, "type": _unparse_type(stmt.annotation)})
            elif isinstance(stmt, ast.Assign):
                for t in stmt.targets:
                    if isinstance(t, ast.Name) and not t.id.startswith("_"):
                        rhs = _dotted_name(stmt.value)
                        if any(k in rhs for k in ("Column", "Field", "ForeignKey", "CharField", "IntegerField", "BooleanField")):
                            fields_list.append({"name": t.id, "type": rhs})
        self.classes.append({
            "name": node.name, "bases": bases, "decorators": decs, "line": node.lineno,
        })
        if not self._class_stack and not self._func_stack and not self._in_type_checking:
            self.top_level_symbols.append((f"class:{node.name}", node.lineno))

        base_leaves = {b.split(".")[-1] for b in bases if b}
        is_model = (
            bool(base_leaves & ORM_MODEL_BASE_LEAVES)
            or any("dataclass" in d for d in decs)
            or (len(fields_list) >= 2 and any("Column" in f["type"] or "Field" in f["type"] for f in fields_list))
        )
        if is_model:
            self.data_models.append({
                "name": node.name,
                "kind": "pydantic_or_dataclass" if ("BaseModel" in base_leaves or any("dataclass" in d for d in decs)) else "orm_model",
                "file": self.rel, "line": node.lineno, "bases": bases, "fields": fields_list[:30],
            })
        self._class_stack.append(node.name)
        self.generic_visit(node)
        self._class_stack.pop()

    def _visit_func(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        is_async = isinstance(node, ast.AsyncFunctionDef)
        decs = [_dotted_name(d) for d in node.decorator_list]
        is_overload = any(d.endswith("overload") for d in decs)
        qual_name = ".".join(self._class_stack + [node.name]) if self._class_stack else node.name

        # Parameters with type hints + FastAPI Depends/Security extraction (defaults & Annotated[])
        params_meta: list[dict[str, str]] = []
        auth_depends: list[str] = []
        non_auth_depends: list[str] = []

        all_args = list(node.args.posonlyargs) + list(node.args.args) + list(node.args.kwonlyargs)
        for arg in all_args:
            params_meta.append({"name": arg.arg, "type": _unparse_type(arg.annotation)})
            # Detect Annotated[T, Depends(...)] / Annotated[T, Security(...)]
            if isinstance(arg.annotation, ast.Subscript) and _dotted_name(arg.annotation.value).endswith("Annotated"):
                sl = arg.annotation.slice
                elts = list(sl.elts) if isinstance(sl, ast.Tuple) else [sl]
                for elt in elts[1:]:
                    if isinstance(elt, ast.Call):
                        ef = _dotted_name(elt.func)
                        if ef.endswith(("Depends", "Security")):
                            dep_fn = _dotted_name(elt.args[0]) if elt.args else ef.split(".")[-1]
                            if _is_auth_dependency(dep_fn, ef.endswith("Security")):
                                auth_depends.append(dep_fn)
                            else:
                                non_auth_depends.append(dep_fn)

        all_defaults = list(node.args.defaults) + [d for d in node.args.kw_defaults if d is not None]
        for dflt in all_defaults:
            if isinstance(dflt, ast.Call):
                ef = _dotted_name(dflt.func)
                if ef.endswith(("Depends", "Security")):
                    dep_fn = _dotted_name(dflt.args[0]) if dflt.args else ef.split(".")[-1]
                    if _is_auth_dependency(dep_fn, ef.endswith("Security")):
                        auth_depends.append(dep_fn)
                    else:
                        non_auth_depends.append(dep_fn)

        self.functions.append({
            "name": node.name, "qualified_name": qual_name, "line": node.lineno,
            "is_async": is_async, "decorators": decs, "parameters": params_meta[:15],
            "return_type": _unparse_type(node.returns),
        })
        if not self._func_stack and not self._in_type_checking and not is_overload:
            sym_key = f"method:{qual_name}" if self._class_stack else f"func:{node.name}"
            self.top_level_symbols.append((sym_key, node.lineno))

        auth_controls: list[str] = []
        for dn in decs:
            if any(k in dn.lower() for k in AUTH_DECORATOR_KEYWORDS):
                auth_controls.append(f"decorator:{dn}")
        for dp in auth_depends:
            auth_controls.append(f"depends:{dp}")

        # Visit body once to gather direct calls attributed strictly to this function
        fn_key = id(node)
        self._func_authz_calls[fn_key] = []
        self._func_stack.append(qual_name)
        for stmt in node.body:
            self.visit(stmt)
        self._func_stack.pop()
        body_authz = self._func_authz_calls.pop(fn_key, [])

        # Route decorators (FastAPI / Flask)
        for dec in node.decorator_list:
            if not isinstance(dec, ast.Call):
                continue
            dfn = _dotted_name(dec.func)
            parts = dfn.split(".")
            if len(parts) < 2:
                continue
            obj_name, meth = parts[0], parts[-1].lower()
            if meth in ("get", "post", "put", "patch", "delete", "options", "head", "route", "api_route"):
                rpath = _const_str(dec.args[0]) if dec.args else None
                if rpath is None:
                    for kw in dec.keywords:
                        if kw.arg == "path":
                            rpath = _const_str(kw.value)
                if rpath is None:
                    continue
                methods = [meth.upper()] if meth not in ("route", "api_route") else ["GET"]
                for kw in dec.keywords:
                    if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple)):
                        ms = [_const_str(e) for e in kw.value.elts]
                        methods = [m.upper() for m in ms if m] or methods
                pfx = self.router_prefixes.get(obj_name, "")
                full_path = _normalize_route_path(pfx, rpath)
                inherited_deps = [f"router_dep:{d}" for d in self.router_deps.get(obj_name, [])]
                all_auth = sorted(set(auth_controls + inherited_deps + [f"call:{c}" for c in body_authz]))
                fw = self.router_frameworks.get(obj_name, "FastAPI" if meth == "api_route" or is_async else "FastAPI/Flask")
                for m in methods:
                    self.routes.append({
                        "method": m, "path": full_path,
                        "canonical_path": _canonical_path_for_alignment(full_path),
                        "handler": qual_name, "file": self.rel, "line": node.lineno,
                        "framework": fw, "auth_controls": all_auth,
                        "non_auth_dependencies": sorted(set(non_auth_depends)),
                        "authenticated_hint": bool(all_auth),
                        "auth_provenance": "documented" if (auth_controls or inherited_deps) else ("inferred" if body_authz else "unknown"),
                    })

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_func(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_func(node)

    def visit_Call(self, node: ast.Call) -> None:
        cname = _dotted_name(node.func)
        leaf = cname.split(".")[-1] if cname else ""
        low = cname.lower()
        lineno = getattr(node, "lineno", 0)
        handler = self._cur_handler()

        # Router mounts
        if leaf in ("include_router", "register_blueprint"):
            r_arg = _dotted_name(node.args[0]) if node.args else ""
            pfx = ""
            for kw in node.keywords:
                if kw.arg in ("prefix", "url_prefix"):
                    s = _const_str(kw.value)
                    if s:
                        pfx = s
            self.router_mounts.append({"target": r_arg, "prefix": pfx, "line": lineno})

        # Auth mechanisms & security controls strictly from AST calls (comment-immune!)
        if low in ("jwt.decode", "jwt.encode") or "oauth2passwordbearer" in low or "httpbearer" in low:
            self._note_mech("JWT / OAuth2 Bearer", lineno)
        if "enterpriserbacmanager" in low or leaf in ("enforce_rbac", "require_permission", "check_permission"):
            self._note_mech("RBAC Policy Engine", lineno)
        if "ed25519" in low or leaf in ("verify_signature", "sign_bytes"):
            self._note_mech("Ed25519 Cryptographic Custody", lineno)
            self.security_controls.add("Ed25519 Cryptographic Verification")
        if low == "hmac.compare_digest":
            self._note_mech("API Key / Local Token", lineno)
        if leaf == "chmod" and len(node.args) >= 2:
            if isinstance(node.args[1], ast.Constant) and node.args[1].value == 0o600:
                self.security_controls.add("Strict 0o600 File Permissions")
        if low.endswith("sqlite3.connect") and node.args:
            s0 = _const_str(node.args[0])
            is_ro = bool(s0 and "mode=ro" in s0)
            if not is_ro and isinstance(node.args[0], ast.JoinedStr):
                is_ro = any(isinstance(v, ast.Constant) and isinstance(v.value, str) and "mode=ro" in v.value for v in node.args[0].values)
            if is_ro:
                self.security_controls.add("SQLite Read-Only URI Mode")
        if leaf == "set_cookie":
            if any(kw.arg in ("httponly", "samesite") for kw in node.keywords):
                self._note_mech("Session Cookie / CSRF", lineno)

        # Authz policy calls attributed once to innermost function
        if any(k in low for k in AUTHZ_CALL_KEYWORDS):
            if self._func_authz_calls:
                last_fk = next(reversed(self._func_authz_calls))
                self._func_authz_calls[last_fk].append(cname)
            req_perm = ""
            for a in node.args:
                s = _const_str(a)
                if s and (":" in s or "." in s or s in ("admin", "read", "write")):
                    req_perm = s
                    break
            pol_entry: dict[str, Any] = {
                "file": self.rel, "line": lineno, "handler": handler, "policy_call": cname,
            }
            if req_perm:
                pol_entry["required_permission"] = req_perm
            self.authz_policies.append(pol_entry)

        # Sinks (attributed strictly once to innermost enclosing function or <module>)
        if leaf in SQL_SINK_CALLS and node.args and _is_dynamic_sql_arg(node.args[0]):
            self.sinks.append({
                "file": self.rel, "line": lineno, "handler": handler,
                "sink_type": "dynamic_sql_query", "cwe_candidate": "CWE-89",
                "call": cname, "severity_hint": "high",
            })
        if leaf in EXEC_SINK_CALLS:
            if leaf in ("eval", "exec") and cname in ("eval", "exec", "builtins.eval", "builtins.exec"):
                self.sinks.append({
                    "file": self.rel, "line": lineno, "handler": handler,
                    "sink_type": "dynamic_code_eval", "cwe_candidate": "CWE-95",
                    "call": cname, "severity_hint": "high",
                })
            elif ("subprocess" in cname or leaf in ("system", "popen")) and (leaf in ("system", "popen") or _has_shell_true(node)):
                self.sinks.append({
                    "file": self.rel, "line": lineno, "handler": handler,
                    "sink_type": "shell_command_execution", "cwe_candidate": "CWE-78",
                    "call": cname, "severity_hint": "high",
                })
        if cname == "yaml.load" and not any(kw.arg == "Loader" and "Safe" in _dotted_name(kw.value) for kw in node.keywords):
            self.sinks.append({
                "file": self.rel, "line": lineno, "handler": handler,
                "sink_type": "unsafe_yaml_deserialization", "cwe_candidate": "CWE-502",
                "call": cname, "severity_hint": "high",
            })
        if leaf in HTTP_SINK_CALLS and any(p in low for p in ("requests.", "httpx.", "urllib.", "aiohttp.")):
            self.sinks.append({
                "file": self.rel, "line": lineno, "handler": handler,
                "sink_type": "outbound_http_request", "cwe_candidate": "CWE-918",
                "call": cname, "severity_hint": "medium",
            })
        self.generic_visit(node)


def _analyze_python_file(rel: str, text: str, *, astroid_mod: Any = None) -> dict[str, Any]:
    """Single-pass Python AST + opt-in bounded Astroid extractor (never executes target code)."""
    mod_name = rel[:-3].replace("/", ".") if rel.endswith(".py") else rel
    info: dict[str, Any] = {
        "module": mod_name, "file": rel, "language": "Python",
        "imports": [], "import_sites": [], "classes": [], "functions": [],
        "top_level_symbols": [], "routes": [], "router_prefixes": {},
        "router_mounts": [], "data_models": [], "auth_mechanisms": [],
        "authz_policies": [], "sinks": [], "security_controls": [],
        "syntax_valid": True, "astroid_resolved_bases": {},
    }
    try:
        tree = ast.parse(text, filename=rel)
    except SyntaxError as ex:
        info["syntax_valid"] = False
        info["syntax_error"] = str(ex)
        info["syntax_line"] = ex.lineno or 0
        info["syntax_offset"] = ex.offset or 0
        return info

    vis = _PyAstAnalyzer(rel)
    vis.visit(tree)

    if astroid_mod is not None and len(text) < 200_000:
        try:
            amod = astroid_mod.parse(text, module_name=mod_name)
            for node in amod.body:
                if isinstance(node, astroid_mod.nodes.ClassDef):
                    anc = []
                    try:
                        for a in node.ancestors():
                            anc.append(a.qname())
                    except Exception:
                        anc = [b.as_string() for b in node.bases]
                    info["astroid_resolved_bases"][node.name] = anc[:10]
        except Exception:
            pass

    info["imports"] = vis.imports
    info["import_sites"] = vis.import_sites
    info["classes"] = vis.classes
    info["functions"] = vis.functions
    info["top_level_symbols"] = vis.top_level_symbols
    info["routes"] = vis.routes
    info["router_prefixes"] = vis.router_prefixes
    info["router_mounts"] = vis.router_mounts
    info["data_models"] = vis.data_models
    info["auth_mechanisms"] = vis.auth_mechanisms
    info["authz_policies"] = vis.authz_policies
    info["sinks"] = vis.sinks
    info["security_controls"] = sorted(vis.security_controls)
    return info


def _analyze_js_ts_file(rel: str, text: str) -> dict[str, Any]:
    """Comment-immune, line-accurate JS & TypeScript structural extractor (Express/Fastify/NestJS/Next.js)."""
    is_ts = rel.endswith((".ts", ".tsx"))
    lang = "TypeScript" if is_ts else "JavaScript"
    clean = _strip_c_style_comments(text)

    import_sites: list[dict[str, Any]] = []
    seen_imp_line: set[tuple[str, int]] = set()
    imp_patterns = (
        re.compile(r"""(?:import|export)\s+(?:[^;'"]*?\s+from\s+)?['"]([^'"]+)['"]"""),
        re.compile(r"""require\(\s*['"]([^'"]+)['"]\s*\)"""),
        re.compile(r"""import\(\s*['"]([^'"]+)['"]\s*\)"""),
    )
    for pat in imp_patterns:
        for m in pat.finditer(clean):
            spec = m.group(1)
            lno = clean[:m.start()].count("\n") + 1
            if (spec, lno) not in seen_imp_line:
                seen_imp_line.add((spec, lno))
                import_sites.append({
                    "module": spec, "names": [], "line_number": lno,
                    "is_relative": spec.startswith("."), "level": 0,
                })

    # Extract TS interfaces / types / enums / classes / Prisma or TypeORM entities
    data_models: list[dict[str, Any]] = []
    classes: list[dict[str, Any]] = []
    functions: list[dict[str, Any]] = []
    top_symbols: list[tuple[str, int]] = []

    for m in re.finditer(r"(?:export\s+)?(interface|type|enum)\s+([A-Za-z_][A-Za-z0-9_]*)", clean):
        kind, nm = m.group(1), m.group(2)
        lno = clean[:m.start()].count("\n") + 1
        top_symbols.append((f"{kind}:{nm}", lno))
        if kind in ("interface", "type"):
            body_idx = clean.find("{", m.end(), m.end() + 40)
            fields_list = []
            if body_idx != -1:
                span = _extract_balanced_span(clean, body_idx, "{", "}")
                for fm in re.finditer(r"^\s*(?:readonly\s+)?([A-Za-z_][A-Za-z0-9_]*)\??\s*:\s*([^;\n,}]+)", span, re.M):
                    fields_list.append({"name": fm.group(1), "type": fm.group(2).strip()[:60]})
            data_models.append({
                "name": nm, "kind": f"ts_{kind}", "file": rel, "line": lno, "fields": fields_list[:30],
            })

    for m in re.finditer(r"(?:export\s+)?(?:abstract\s+)?class\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s+extends\s+([A-Za-z0-9_.]+))?", clean):
        nm, base = m.group(1), m.group(2) or ""
        lno = clean[:m.start()].count("\n") + 1
        classes.append({"name": nm, "bases": [base] if base else [], "line": lno})
        top_symbols.append((f"class:{nm}", lno))
        pre_ctx = clean[max(0, m.start() - 160): m.start()]
        if re.search(r"@(?:Entity|Schema|ObjectType|Model)\s*\(", pre_ctx):
            data_models.append({"name": nm, "kind": "ts_orm_entity", "file": rel, "line": lno, "bases": [base] if base else [], "fields": []})

    for m in re.finditer(r"(?:export\s+)?(?:async\s+)?function\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", clean):
        nm = m.group(1)
        lno = clean[:m.start()].count("\n") + 1
        functions.append({"name": nm, "line": lno})
        top_symbols.append((f"func:{nm}", lno))

    routes: list[dict[str, Any]] = []
    authz_policies: list[dict[str, Any]] = []
    auth_mechanisms: list[dict[str, Any]] = []
    sinks: list[dict[str, Any]] = []
    frameworks_hit: set[str] = set()

    # 1. Express / Fastify / Hono routes with exact balanced-paren argument span (ZERO cross-route bleed!)
    route_re = re.compile(r"""\b([A-Za-z_$][A-Za-z0-9_$]*)\.(get|post|put|patch|delete)\s*\(\s*['"]([^'"]+)['"]""", re.I)
    for m in route_re.finditer(clean):
        obj, meth, raw_p = m.group(1), m.group(2).upper(), m.group(3)
        if obj.lower() in ("console", "map", "headers", "searchparams", "url", "axios", "http", "https", "fetch", "localstorage", "redis"):
            continue
        open_p = clean.find("(", m.start())
        call_span = _extract_balanced_span(clean, open_p, "(", ")")
        lno = clean[:m.start()].count("\n") + 1
        pth = _normalize_route_path("", raw_p)
        span_low = call_span.lower()
        auth_hit = bool(re.search(r"(?:requireauth|authmiddleware|authenticate|verifytoken|isauthenticated|rbac|protect|jwt|passport\.authenticate|checkauth|ensureauth)", span_low))
        # Extract last named identifier arg as handler hint
        id_args = re.findall(r",\s*([A-Za-z_$][A-Za-z0-9_$.]*)", call_span)
        handler_nm = id_args[-1] if id_args else "js_handler"
        if auth_hit:
            authz_policies.append({"file": rel, "line": lno, "handler": handler_nm, "policy_call": "middleware:auth"})
        frameworks_hit.add("Fastify" if "fastify" in obj.lower() else "Express/Fastify")
        routes.append({
            "method": meth, "path": pth, "canonical_path": _canonical_path_for_alignment(pth),
            "handler": handler_nm, "file": rel, "line": lno,
            "framework": "Fastify" if "fastify" in obj.lower() else "Express/Fastify",
            "auth_controls": ["middleware:auth"] if auth_hit else [],
            "authenticated_hint": auth_hit,
            "auth_provenance": "inferred" if auth_hit else "unknown",
        })

    # 2. NestJS @Controller + @Get/@Post/@Put/@Patch/@Delete + @UseGuards/@Roles
    ctrl_m = re.search(r"""@Controller\s*\(\s*(?:['"]([^'"]*)['"])?\s*\)""", clean)
    if ctrl_m:
        frameworks_hit.add("NestJS")
        ctrl_pfx = ctrl_m.group(1) or ""
        ctrl_ctx = clean[max(0, ctrl_m.start() - 200): ctrl_m.end() + 200]
        ctrl_guards = re.findall(r"@(?:UseGuards|Roles)\s*\(([^)]+)\)", ctrl_ctx)
        for m in re.finditer(r"""@(Get|Post|Put|Patch|Delete)\s*\(\s*(?:['"]([^'"]*)['"])?\s*\)""", clean):
            meth, sub_p = m.group(1).upper(), m.group(2) or ""
            lno = clean[:m.start()].count("\n") + 1
            after = clean[m.end(): m.end() + 240]
            h_m = re.search(r"(?:async\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(", after)
            handler_nm = h_m.group(1) if h_m else "nest_handler"
            local_ctx = clean[max(0, m.start() - 180): m.end() + 140]
            guards = list(ctrl_guards) + re.findall(r"@(?:UseGuards|Roles)\s*\(([^)]+)\)", local_ctx)
            full_p = _normalize_route_path(ctrl_pfx, sub_p)
            auth_ctrls = [f"decorator:{g.strip()}" for g in guards if g.strip()]
            for g in guards:
                authz_policies.append({"file": rel, "line": lno, "handler": handler_nm, "policy_call": f"NestGuard:{g.strip()}"})
            routes.append({
                "method": meth, "path": full_p, "canonical_path": _canonical_path_for_alignment(full_p),
                "handler": handler_nm, "file": rel, "line": lno, "framework": "NestJS",
                "auth_controls": sorted(set(auth_ctrls)), "authenticated_hint": bool(auth_ctrls),
                "auth_provenance": "documented" if auth_ctrls else "unknown",
            })

    # 3. Next.js App Router (`app/**/route.ts(x)`) & Pages Router (`pages/api/**/*`)
    rel_posix = rel.replace("\\", "/")
    if re.search(r"(?:^|/)app/.*/route\.(?:ts|tsx|js|jsx)$", rel_posix):
        frameworks_hit.add("Next.js")
        route_sub = re.sub(r"^.*?app/", "/", rel_posix)
        route_sub = re.sub(r"/route\.(?:ts|tsx|js|jsx)$", "", route_sub) or "/"
        for m in re.finditer(r"export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE)\s*\(", clean):
            meth = m.group(1)
            lno = clean[:m.start()].count("\n") + 1
            body_win = clean[m.end(): m.end() + 300].lower()
            auth_hit = bool(re.search(r"(?:getserversession|verifytoken|requireauth|auth\(|checkpermission)", body_win))
            routes.append({
                "method": meth, "path": route_sub, "canonical_path": _canonical_path_for_alignment(route_sub),
                "handler": meth, "file": rel, "line": lno, "framework": "Next.js",
                "auth_controls": ["call:session_auth"] if auth_hit else [], "authenticated_hint": auth_hit,
                "auth_provenance": "inferred" if auth_hit else "unknown",
            })
    elif re.search(r"(?:^|/)pages/api/.+\.(?:ts|tsx|js|jsx)$", rel_posix):
        frameworks_hit.add("Next.js")
        route_sub = re.sub(r"^.*?pages", "", rel_posix)
        route_sub = re.sub(r"\.(?:ts|tsx|js|jsx)$", "", route_sub)
        route_sub = re.sub(r"/index$", "", route_sub) or "/api"
        auth_hit = bool(re.search(r"(?:getserversession|verifytoken|requireauth)", clean.lower()))
        routes.append({
            "method": "ANY", "path": route_sub, "canonical_path": _canonical_path_for_alignment(route_sub),
            "handler": "default", "file": rel, "line": 1, "framework": "Next.js",
            "auth_controls": ["call:session_auth"] if auth_hit else [], "authenticated_hint": auth_hit,
            "auth_provenance": "inferred" if auth_hit else "unknown",
        })

    # 4. JS/TS sinks (comment-immune via `clean`!)
    for pat, stype, cwe, call_lbl in (
        (r"\beval\s*\(", "dynamic_code_eval", "CWE-95", "eval"),
        (r"\bchild_process\.(?:exec|execSync)\s*\(", "shell_command_execution", "CWE-78", "child_process.exec"),
        (r"dangerouslySetInnerHTML", "dom_xss_sink", "CWE-79", "dangerouslySetInnerHTML"),
        (r"\.(?:query|execute)\s*\(\s*`[^`]*\$\{", "dynamic_sql_query", "CWE-89", "sql.template_literal"),
    ):
        for m in re.finditer(pat, clean):
            sinks.append({
                "file": rel, "line": clean[:m.start()].count("\n") + 1, "handler": "js_ts_module",
                "sink_type": stype, "cwe_candidate": cwe, "call": call_lbl, "severity_hint": "high",
            })

    if re.search(r"(?:jsonwebtoken|jwt\.verify|@nestjs/jwt)", clean, re.I):
        auth_mechanisms.append({"mechanism": "JWT / OAuth2 Bearer", "file": rel})

    # Basic syntax balance check (unterminated braces)
    syntax_valid = True
    syntax_err = ""
    if clean.count("{") != clean.count("}"):
        syntax_valid = False
        syntax_err = f"Unbalanced braces: '{{'={clean.count('{')} vs '}}'={clean.count('}')}"

    return {
        "module": rel, "file": rel, "language": lang,
        "imports": [s["module"] for s in import_sites], "import_sites": import_sites,
        "classes": classes, "functions": functions, "top_level_symbols": top_symbols,
        "routes": routes, "data_models": data_models, "auth_mechanisms": auth_mechanisms,
        "authz_policies": authz_policies, "sinks": sinks, "frameworks_hit": sorted(frameworks_hit),
        "syntax_valid": syntax_valid, "syntax_error": syntax_err,
    }


def _analyze_java_file(rel: str, text: str) -> dict[str, Any]:
    """Read-only Java structural extractor: package, imports, Spring/JAX-RS routes, Security annotations, JPA models, sinks."""
    clean = _strip_c_style_comments(text)
    pkg_m = re.search(r"^\s*package\s+([A-Za-z0-9_.]+)\s*;", clean, re.M)
    pkg = pkg_m.group(1) if pkg_m else ""
    stem = Path(rel).stem
    mod_name = f"{pkg}.{stem}" if pkg else rel

    import_sites: list[dict[str, Any]] = []
    for m in re.finditer(r"^\s*import\s+(?:static\s+)?([A-Za-z0-9_.*]+)\s*;", clean, re.M):
        import_sites.append({
            "module": m.group(1), "names": [], "line_number": clean[:m.start()].count("\n") + 1,
            "is_relative": False, "level": 0,
        })

    classes: list[dict[str, Any]] = []
    data_models: list[dict[str, Any]] = []
    routes: list[dict[str, Any]] = []
    authz_policies: list[dict[str, Any]] = []
    auth_mechanisms: list[dict[str, Any]] = []
    sinks: list[dict[str, Any]] = []
    top_symbols: list[tuple[str, int]] = []
    frameworks_hit: set[str] = set()

    # Detect class/interface/record/enum declarations
    class_prefix = ""
    class_auth: list[str] = []
    for m in re.finditer(r"\b(?:public|protected|private)?\s*(?:abstract|final|static)?\s*(class|interface|record|enum)\s+([A-Za-z_][A-Za-z0-9_]*)", clean):
        kind, cname = m.group(1), m.group(2)
        lno = clean[:m.start()].count("\n") + 1
        pre = clean[max(0, m.start() - 320): m.start()]
        decs = re.findall(r"@([A-Za-z_][A-Za-z0-9_]*)", pre)
        classes.append({"name": cname, "kind": kind, "decorators": decs, "line": lno})
        top_symbols.append((f"java_{kind}:{pkg}.{cname}" if pkg else f"java_{kind}:{cname}", lno))

        if any(d in ("RestController", "Controller") for d in decs):
            frameworks_hit.add("Spring Boot")
        rm = re.search(r"""@(?:RequestMapping|Path)\s*\(\s*(?:(?:value|path)\s*=\s*)?"([^"]+)" """, pre, re.X)
        if rm:
            class_prefix = rm.group(1)
            if "@Path" in pre:
                frameworks_hit.add("JAX-RS")
        for am in re.finditer(r"""@(PreAuthorize|PostAuthorize|Secured|RolesAllowed|PermitAll|DenyAll)\s*(?:\(([^)]*)\))?""", pre):
            expr = (am.group(2) or "").strip()
            class_auth.append(f"annotation:@{am.group(1)}({expr})" if expr else f"annotation:@{am.group(1)}")
            authz_policies.append({"file": rel, "line": lno, "handler": cname, "policy_call": f"@{am.group(1)}({expr})"})
            frameworks_hit.add("Spring Security")

        if kind == "record" or any(d in ("Entity", "Table", "Document", "Embeddable") for d in decs):
            if any(d in ("Entity", "Table", "Embeddable") for d in decs):
                frameworks_hit.add("Hibernate/JPA")
            body_idx = clean.find("{", m.end(), m.end() + 180)
            fields_list = []
            if kind == "record":
                p_idx = clean.find("(", m.end(), m.end() + 40)
                if p_idx != -1:
                    pspan = _extract_balanced_span(clean, p_idx, "(", ")")[1:-1]
                    for part in pspan.split(","):
                        toks = part.strip().split()
                        if len(toks) >= 2:
                            fields_list.append({"name": toks[-1], "type": " ".join(toks[:-1])})
            elif body_idx != -1:
                bspan = _extract_balanced_span(clean, body_idx, "{", "}")
                for fm in re.finditer(r"private\s+([A-Za-z0-9_<>, ?]+?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*;", bspan):
                    fields_list.append({"name": fm.group(2), "type": fm.group(1).strip()})
            data_models.append({
                "name": cname, "kind": "java_record" if kind == "record" else "jpa_entity",
                "file": rel, "line": lno, "fields": fields_list[:30],
            })

    # Spring method routes (@GetMapping/@PostMapping/@PutMapping/@PatchMapping/@DeleteMapping/@RequestMapping)
    spring_re = re.compile(
        r"""@(GetMapping|PostMapping|PutMapping|PatchMapping|DeleteMapping|RequestMapping)\s*(?:\(([^)]*)\))?"""
    )
    for m in spring_re.finditer(clean):
        ann, arg_txt = m.group(1), (m.group(2) or "")
        # Skip class-level @RequestMapping already captured
        after_120 = clean[m.end(): m.end() + 160]
        if re.match(r"\s*(?:@[A-Za-z0-9_().\"'=\s,{}]*\s*)*(?:public|protected|private)?\s*(?:abstract|final)?\s*(?:class|interface)\b", after_120):
            continue
        lno = clean[:m.start()].count("\n") + 1
        frameworks_hit.add("Spring Boot")
        p_m = re.search(r'"([^"]*)"', arg_txt)
        sub_p = p_m.group(1) if p_m else ""
        if ann == "RequestMapping":
            meth_m = re.search(r"RequestMethod\.(GET|POST|PUT|PATCH|DELETE)", arg_txt)
            meth = meth_m.group(1) if meth_m else "GET"
        else:
            meth = ann.replace("Mapping", "").upper()
        h_m = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(", after_120)
        handler_nm = h_m.group(1) if h_m else "java_handler"
        local_ctx = clean[max(0, m.start() - 220): m.end() + 120]
        m_auth = list(class_auth)
        for am in re.finditer(r"""@(PreAuthorize|PostAuthorize|Secured|RolesAllowed|PermitAll|DenyAll)\s*(?:\(([^)]*)\))?""", local_ctx):
            expr = (am.group(2) or "").strip()
            tag = f"annotation:@{am.group(1)}({expr})" if expr else f"annotation:@{am.group(1)}"
            if tag not in m_auth:
                m_auth.append(tag)
            authz_policies.append({"file": rel, "line": lno, "handler": handler_nm, "policy_call": f"@{am.group(1)}({expr})"})
        full_p = _normalize_route_path(class_prefix, sub_p)
        routes.append({
            "method": meth, "path": full_p, "canonical_path": _canonical_path_for_alignment(full_p),
            "handler": handler_nm, "file": rel, "line": lno, "framework": "Spring Boot",
            "auth_controls": sorted(set(m_auth)), "authenticated_hint": bool(m_auth),
            "auth_provenance": "documented" if m_auth else "unknown",
        })

    # JAX-RS method routes (@GET/@POST/@PUT/@PATCH/@DELETE + optional @Path)
    for m in re.finditer(r"@(GET|POST|PUT|PATCH|DELETE)\b", clean):
        meth = m.group(1)
        lno = clean[:m.start()].count("\n") + 1
        frameworks_hit.add("JAX-RS")
        local_ctx = clean[max(0, m.start() - 200): m.end() + 200]
        pm = re.search(r"""@Path\s*\(\s*"([^"]*)"\s*\)""", local_ctx)
        sub_p = pm.group(1) if pm else ""
        h_m = re.search(r"\b(?:public|protected)?\s*[A-Za-z0-9_<>, ?]+\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(", clean[m.end(): m.end() + 220])
        handler_nm = h_m.group(1) if h_m else "jaxrs_handler"
        m_auth = list(class_auth)
        for am in re.finditer(r"""@(RolesAllowed|PermitAll|DenyAll|PreAuthorize|Secured)\s*(?:\(([^)]*)\))?""", local_ctx):
            expr = (am.group(2) or "").strip()
            m_auth.append(f"annotation:@{am.group(1)}({expr})" if expr else f"annotation:@{am.group(1)}")
        full_p = _normalize_route_path(class_prefix, sub_p)
        routes.append({
            "method": meth, "path": full_p, "canonical_path": _canonical_path_for_alignment(full_p),
            "handler": handler_nm, "file": rel, "line": lno, "framework": "JAX-RS",
            "auth_controls": sorted(set(m_auth)), "authenticated_hint": bool(m_auth),
            "auth_provenance": "documented" if m_auth else "unknown",
        })

    if re.search(r"\b(?:SecurityFilterChain|HttpSecurity|@EnableWebSecurity|@PreAuthorize|@Secured)\b", clean):
        auth_mechanisms.append({"mechanism": "Spring Security / RBAC", "file": rel})

    # Java static sinks (comment-immune via `clean`!)
    for pat, stype, cwe, call_lbl in (
        (r"\b(?:executeQuery|executeUpdate|createNativeQuery)\s*\([^)]*\+", "dynamic_sql_query", "CWE-89", "Statement.executeQuery"),
        (r"\b(?:Runtime\.getRuntime\(\)\.exec|new\s+ProcessBuilder)\s*\(", "shell_command_execution", "CWE-78", "Runtime.exec/ProcessBuilder"),
        (r"\bObjectInputStream\b", "unsafe_java_deserialization", "CWE-502", "ObjectInputStream"),
        (r"\bDocumentBuilderFactory\.newInstance\s*\(", "xml_xxe_candidate", "CWE-611", "DocumentBuilderFactory"),
    ):
        for m in re.finditer(pat, clean):
            sinks.append({
                "file": rel, "line": clean[:m.start()].count("\n") + 1, "handler": stem,
                "sink_type": stype, "cwe_candidate": cwe, "call": call_lbl, "severity_hint": "high",
            })

    syntax_valid = clean.count("{") == clean.count("}")
    syntax_err = "" if syntax_valid else f"Unbalanced Java braces: '{{'={clean.count('{')} vs '}}'={clean.count('}')}"

    return {
        "module": mod_name, "file": rel, "language": "Java", "package": pkg,
        "imports": [s["module"] for s in import_sites], "import_sites": import_sites,
        "classes": classes, "functions": [], "top_level_symbols": top_symbols,
        "routes": routes, "data_models": data_models, "auth_mechanisms": auth_mechanisms,
        "authz_policies": authz_policies, "sinks": sinks, "frameworks_hit": sorted(frameworks_hit),
        "syntax_valid": syntax_valid, "syntax_error": syntax_err,
    }


def _analyze_go_file(rel: str, text: str) -> dict[str, Any]:
    """Lightweight read-only Go structural extractor (package, imports, routes, struct models)."""
    clean = _strip_c_style_comments(text)
    pkg_m = re.search(r"^\s*package\s+([A-Za-z0-9_]+)", clean, re.M)
    pkg = pkg_m.group(1) if pkg_m else Path(rel).parent.name or "main"
    import_sites: list[dict[str, Any]] = []
    for m in re.finditer(r'^\s*(?:import\s+)?(?:[A-Za-z0-9_.]+\s+)?"([^"]+)"', clean, re.M):
        if "/" in m.group(1) or m.group(1) in ("net/http", "database/sql", "os/exec", "crypto/tls"):
            import_sites.append({
                "module": m.group(1), "names": [], "line_number": clean[:m.start()].count("\n") + 1,
                "is_relative": False, "level": 0,
            })
    data_models = []
    for m in re.finditer(r"type\s+([A-Za-z_][A-Za-z0-9_]*)\s+struct\s*\{", clean):
        data_models.append({
            "name": m.group(1), "kind": "go_struct", "file": rel,
            "line": clean[:m.start()].count("\n") + 1, "fields": [],
        })
    routes = []
    for m in re.finditer(r"""\b(?:[A-Za-z_][A-Za-z0-9_]*)\.(GET|POST|PUT|PATCH|DELETE|HandleFunc)\s*\(\s*"([^"]+)"\s*,\s*([A-Za-z0-9_.]+)""", clean):
        meth = "ANY" if m.group(1) == "HandleFunc" else m.group(1)
        pth = _normalize_route_path("", m.group(2))
        routes.append({
            "method": meth, "path": pth, "canonical_path": _canonical_path_for_alignment(pth),
            "handler": m.group(3), "file": rel, "line": clean[:m.start()].count("\n") + 1,
            "framework": "Go HTTP", "auth_controls": [], "authenticated_hint": False, "auth_provenance": "unknown",
        })
    return {
        "module": rel, "file": rel, "language": "Go", "package": pkg,
        "imports": [s["module"] for s in import_sites], "import_sites": import_sites,
        "classes": [], "functions": [], "top_level_symbols": [],
        "routes": routes, "data_models": data_models, "auth_mechanisms": [],
        "authz_policies": [], "sinks": [], "frameworks_hit": [],
        "syntax_valid": clean.count("{") == clean.count("}"), "syntax_error": "",
    }


def _analyze_sql_file(rel: str, text: str) -> list[dict[str, Any]]:
    """Comment-immune SQL CREATE TABLE extractor supporting schema.table and nested parens."""
    clean = _strip_sql_comments(text)
    models = []
    hdr_re = re.compile(
        r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:[`\"']?[a-zA-Z_][a-zA-Z0-9_]*[`\"']?\.)?[`\"']?([a-zA-Z_][a-zA-Z0-9_]*)[`\"']?\s*\(",
        re.I,
    )
    for m in hdr_re.finditer(clean):
        tbl = m.group(1)
        open_idx = m.end() - 1
        span = _extract_balanced_span(clean, open_idx, "(", ")")[1:-1]
        cols = []
        for ln in span.splitlines():
            ln = ln.strip().rstrip(",")
            if not ln or ln.upper().startswith(("PRIMARY", "FOREIGN", "UNIQUE", "CHECK", "CONSTRAINT")):
                continue
            sp = ln.split()
            if len(sp) >= 2:
                cols.append({"name": sp[0].strip('`"\''), "type": sp[1].rstrip(",")})
        models.append({
            "name": tbl, "kind": "sql_table", "file": rel,
            "line": clean[:m.start()].count("\n") + 1, "fields": cols[:30],
        })
    return models


def _resolve_local_ref(doc: dict[str, Any], ref: str) -> dict[str, Any] | None:
    if not isinstance(ref, str) or not ref.startswith("#/"):
        return None
    cur: Any = doc
    for part in ref[2:].split("/"):
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur if isinstance(cur, dict) else None


def parse_openapi_document(path: Path, *, syntax_errors_out: list[dict[str, Any]] | None = None, rel_path: str = "") -> dict[str, Any] | None:
    """Defensive local OpenAPI 3.0/3.1 or Swagger 2.0 JSON/YAML specification parser (read-only)."""
    text, _ = _safe_read_text(path, max_bytes=1_000_000)
    if not text.strip():
        return None
    label = rel_path or str(path)
    try:
        doc = json.loads(text) if path.suffix.lower() == ".json" else yaml.safe_load(text)
    except Exception as ex:
        if syntax_errors_out is not None and any(k in path.name.lower() for k in ("openapi", "swagger", "api", "config", "package", "tsconfig")):
            syntax_errors_out.append({"file": label, "language": path.suffix.lstrip(".").upper(), "line_number": getattr(getattr(ex, "problem_mark", None), "line", 0) + 1 if hasattr(ex, "problem_mark") else getattr(ex, "lineno", 0), "error": str(ex)[:200]})
        return None
    if not isinstance(doc, dict):
        return None
    version = str(doc.get("openapi") or doc.get("swagger") or "")
    if not (version.startswith("3.") or version.startswith("2.")):
        return None

    base_path = str(doc.get("basePath") or "") if version.startswith("2.") else ""
    raw_servers = doc.get("servers")
    servers = [str(s.get("url") or "") for s in (raw_servers if isinstance(raw_servers, list) else []) if isinstance(s, dict)]
    if version.startswith("2.") and doc.get("host"):
        schemes = doc.get("schemes") if isinstance(doc.get("schemes"), list) else ["http"]
        servers = [f"{sc}://{doc['host']}{base_path}" for sc in schemes]
    elif version.startswith("3.") and servers and not base_path:
        try:
            u0 = urlparse(servers[0])
            if u0.path and u0.path != "/":
                base_path = u0.path.rstrip("/")
        except Exception:
            pass

    comps = doc.get("components") if isinstance(doc.get("components"), dict) else {}
    sec_schemes = (comps.get("securitySchemes") if version.startswith("3.") else doc.get("securityDefinitions"))
    sec_schemes = sec_schemes if isinstance(sec_schemes, dict) else {}
    schemas = (comps.get("schemas") if version.startswith("3.") else doc.get("definitions"))
    schemas = schemas if isinstance(schemas, dict) else {}
    raw_gsec = doc.get("security")
    global_security = raw_gsec if isinstance(raw_gsec, list) else []

    def _expand_params(raw_list: Any) -> list[dict[str, Any]]:
        res = []
        if not isinstance(raw_list, list):
            return res
        for p in raw_list:
            if not isinstance(p, dict):
                continue
            if "$ref" in p:
                resolved = _resolve_local_ref(doc, str(p["$ref"]))
                if resolved:
                    p = resolved
            res.append({"name": str(p.get("name") or ""), "in": str(p.get("in") or ""), "required": bool(p.get("required"))})
        return res

    operations: list[dict[str, Any]] = []
    paths_obj = doc.get("paths")
    if isinstance(paths_obj, dict):
        for raw_path, path_item in paths_obj.items():
            if not isinstance(path_item, dict):
                continue
            full_p = _normalize_route_path(base_path, str(raw_path))
            raw_p_norm = _normalize_route_path("", str(raw_path))
            path_params = _expand_params(path_item.get("parameters"))
            for meth in ("get", "post", "put", "patch", "delete", "options", "head", "trace"):
                op = path_item.get(meth)
                if not isinstance(op, dict):
                    continue
                op_sec = op.get("security") if "security" in op else global_security
                if not isinstance(op_sec, list):
                    op_sec = []
                params = path_params + _expand_params(op.get("parameters"))
                resps = op.get("responses")
                operations.append({
                    "method": meth.upper(),
                    "path": raw_p_norm,
                    "full_path_with_server_prefix": full_p,
                    "canonical_path": _canonical_path_for_alignment(raw_p_norm),
                    "canonical_full_path": _canonical_path_for_alignment(full_p),
                    "operation_id": str(op.get("operationId") or f"{meth}_{raw_p_norm}"),
                    "security": op_sec,
                    "has_security": bool(op_sec and any(bool(s) for s in op_sec)),
                    "parameters": params,
                    "response_codes": sorted(str(k) for k in resps.keys()) if isinstance(resps, dict) else [],
                })

    webhooks_obj = doc.get("webhooks")
    webhooks_count = len(webhooks_obj) if isinstance(webhooks_obj, dict) else 0

    info_obj = doc.get("info") if isinstance(doc.get("info"), dict) else {}
    schema_models = []
    for sname, sdef in schemas.items():
        if isinstance(sdef, dict):
            props = sdef.get("properties") if isinstance(sdef.get("properties"), dict) else {}
            schema_models.append({
                "name": str(sname), "kind": "openapi_schema", "file": label, "line": 1,
                "fields": [{"name": str(k), "type": str(v.get("type", "object")) if isinstance(v, dict) else "any"} for k, v in list(props.items())[:30]],
            })

    return {
        "file": label,
        "spec_version": version,
        "title": str(info_obj.get("title") or ""),
        "api_version": str(info_obj.get("version") or ""),
        "servers": servers,
        "server_base_path": base_path,
        "security_schemes": sorted(sec_schemes.keys()),
        "global_security": global_security,
        "schema_names": sorted(schemas.keys()),
        "schema_models": schema_models,
        "webhooks_count": webhooks_count,
        "operations_count": len(operations),
        "operations": operations,
    }


def lint_openapi_spec_defensively(spec: dict[str, Any]) -> list[dict[str, Any]]:
    """Spectral-inspired deterministic OWASP OpenAPI security lint checks (read-only)."""
    findings: list[dict[str, Any]] = []
    sf = spec.get("file", "")
    for srv in spec.get("servers", []):
        if srv.startswith("http://") and not re.match(r"^http://(?:127\.0\.0\.1|localhost)(?::\d+)?", srv):
            findings.append({
                "rule_id": "OWASP-API-SERVER-HTTPS", "severity": "medium", "cwe": "CWE-319",
                "file": sf, "message": f"Non-localhost cleartext HTTP server URL declared: {srv}",
            })
    if not spec.get("security_schemes"):
        findings.append({
            "rule_id": "OWASP-API-NO-SECURITY-SCHEMES", "severity": "high", "cwe": "CWE-306",
            "file": sf, "message": "OpenAPI specification declares zero securitySchemes.",
        })
    public_seg_re = re.compile(r"/(?:login|signin|oauth/token|token|health|healthz|readyz|register|public)(?:/|$)", re.I)
    for op in spec.get("operations", []):
        if op["method"] in ("POST", "PUT", "PATCH", "DELETE") and not op["has_security"]:
            if not public_seg_re.search(op["path"]):
                findings.append({
                    "rule_id": "OWASP-API-UNAUTH-MUTATION", "severity": "high", "cwe": "CWE-306",
                    "file": sf, "operation": f"{op['method']} {op['path']}",
                    "message": f"Mutating operation {op['method']} {op['path']} has no security requirement.",
                })
        for p in op.get("parameters", []):
            if p.get("in") == "query" and SENSITIVE_QUERY_PARAM_RE.search(p.get("name", "")):
                findings.append({
                    "rule_id": "OWASP-API-SENSITIVE-QUERY-PARAM", "severity": "medium", "cwe": "CWE-598",
                    "file": sf, "operation": f"{op['method']} {op['path']}",
                    "message": f"Sensitive parameter '{p['name']}' passed in URL query string.",
                })
        if op["has_security"]:
            codes = set(op.get("response_codes") or [])
            if not ({"401", "403", "4XX", "default"} & codes):
                findings.append({
                    "rule_id": "OWASP-API-MISSING-AUTH-ERROR-RESPONSE", "severity": "low", "cwe": "CWE-285",
                    "file": sf, "operation": f"{op['method']} {op['path']}",
                    "message": f"Authenticated operation {op['method']} {op['path']} omits 401/403 response schema.",
                })
    return findings


def _extract_manifest_dependencies(
    root: Path,
    files: list[Path],
    syntax_errors_out: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]], dict[str, Any]]:
    """Ecosystem-scoped dependency & framework extractor with exact `source_file` + `line_number` + `provenance`."""
    deps: list[dict[str, Any]] = []
    frameworks: dict[str, dict[str, Any]] = {}
    extra_meta: dict[str, Any] = {"go_module_path": "", "tsconfig_paths": {}}

    def _note_fw(eco: str, pkg_raw: str, src: str, line_no: int) -> None:
        pkg_low = pkg_raw.strip().lower()
        group_id, _, art_id = pkg_low.partition(":")
        for rule_eco, key, mode, fname, lang in ECOSYSTEM_FRAMEWORK_RULES:
            if rule_eco != eco:
                continue
            matched = (
                (mode == "exact" and pkg_low == key)
                or (mode == "prefix" and (pkg_low == key or pkg_low.startswith(key + "/")))
                or (mode == "prefix_artifact" and (art_id.startswith(key) or pkg_low.startswith(key)))
                or (mode == "prefix_group" and group_id.startswith(key))
            )
            if matched:
                frameworks[fname] = {
                    "framework": fname, "language": lang, "evidence": f"{src}:{line_no}",
                    "source_file": src, "line_number": line_no,
                    "provenance": "documented", "evidence_kind": f"manifest:{eco}",
                }

    def _parse_pep508(spec: str) -> tuple[str, str]:
        s = spec.split(";", 1)[0].strip()
        m = re.match(r"^([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*([=<>!~]+.*)?$", s)
        if not m:
            return "", ""
        return m.group(1), (m.group(2) or "unpinned").strip()

    for p in files:
        rel = str(p.relative_to(root))
        nm = p.name.lower()
        if nm == "requirements.txt" or (nm.startswith("requirements") and nm.endswith(".txt")):
            txt, _ = _safe_read_text(p)
            for lno, raw_ln in enumerate(txt.splitlines(), 1):
                ln = raw_ln.split("#", 1)[0].strip()
                if not ln or ln.startswith("-"):
                    continue
                pkg, ver = _parse_pep508(ln)
                if pkg:
                    deps.append({
                        "ecosystem": "PyPI", "name": pkg, "version_spec": ver,
                        "manifest": rel, "source_file": rel, "line_number": lno,
                        "provenance": "documented", "evidence_kind": "manifest_dependency",
                    })
                    _note_fw("PyPI", pkg, rel, lno)
        elif nm == "pyproject.toml":
            txt, _ = _safe_read_text(p)
            try:
                tdata = tomllib.loads(txt)
                lines = txt.splitlines()

                def _find_line(tok: str) -> int:
                    low_tok = tok.lower()
                    for idx, l in enumerate(lines, 1):
                        if low_tok in l.lower():
                            return idx
                    return 1

                proj_deps: list[str] = list((tdata.get("project") or {}).get("dependencies") or [])
                for grp in ((tdata.get("project") or {}).get("optional-dependencies") or {}).values():
                    if isinstance(grp, list):
                        proj_deps.extend(str(x) for x in grp)
                for raw_spec in proj_deps:
                    pkg, ver = _parse_pep508(str(raw_spec))
                    if pkg:
                        lno = _find_line(pkg)
                        deps.append({
                            "ecosystem": "PyPI", "name": pkg, "version_spec": ver,
                            "manifest": rel, "source_file": rel, "line_number": lno,
                            "provenance": "documented", "evidence_kind": "manifest_dependency",
                        })
                        _note_fw("PyPI", pkg, rel, lno)
                poetry_deps = ((tdata.get("tool") or {}).get("poetry") or {}).get("dependencies") or {}
                if isinstance(poetry_deps, dict):
                    for pkg, vspec in poetry_deps.items():
                        if str(pkg).lower() == "python":
                            continue
                        lno = _find_line(str(pkg))
                        deps.append({
                            "ecosystem": "PyPI", "name": str(pkg), "version_spec": str(vspec),
                            "manifest": rel, "source_file": rel, "line_number": lno,
                            "provenance": "documented", "evidence_kind": "manifest_dependency",
                        })
                        _note_fw("PyPI", str(pkg), rel, lno)
            except Exception as ex:
                syntax_errors_out.append({"file": rel, "language": "TOML", "line_number": 0, "error": str(ex)[:200]})
        elif nm == "package.json":
            txt, _ = _safe_read_text(p)
            try:
                pj = json.loads(txt)
                lines = txt.splitlines()
                for sec in ("dependencies", "devDependencies", "peerDependencies"):
                    sec_obj = pj.get(sec)
                    if not isinstance(sec_obj, dict):
                        continue
                    for pkg, ver in sec_obj.items():
                        lno = next((i for i, l in enumerate(lines, 1) if f'"{pkg}"' in l), 1)
                        deps.append({
                            "ecosystem": "npm", "name": pkg, "version_spec": str(ver),
                            "manifest": rel, "scope": sec, "source_file": rel, "line_number": lno,
                            "provenance": "documented", "evidence_kind": "manifest_dependency",
                        })
                        _note_fw("npm", pkg, rel, lno)
            except Exception as ex:
                syntax_errors_out.append({"file": rel, "language": "JSON", "line_number": getattr(ex, "lineno", 0), "error": str(ex)[:200]})
        elif nm == "pom.xml":
            txt, _ = _safe_read_text(p)
            try:
                xml_root = ET.fromstring(txt)
                lines = txt.splitlines()
                for dep_el in xml_root.iter():
                    if not dep_el.tag.endswith("dependency"):
                        continue
                    gid = aid = ver = scope = ""
                    for child in dep_el:
                        tag = child.tag.split("}")[-1]
                        val = (child.text or "").strip()
                        if tag == "groupId":
                            gid = val
                        elif tag == "artifactId":
                            aid = val
                        elif tag == "version":
                            ver = val
                        elif tag == "scope":
                            scope = val
                    if aid:
                        coord = f"{gid}:{aid}" if gid else aid
                        lno = next((i for i, l in enumerate(lines, 1) if f">{aid}<" in l), 1)
                        deps.append({
                            "ecosystem": "Maven", "name": coord, "version_spec": ver or "managed",
                            "scope": scope or "compile", "manifest": rel, "source_file": rel,
                            "line_number": lno, "provenance": "documented", "evidence_kind": "manifest_dependency",
                        })
                        _note_fw("Maven", coord, rel, lno)
            except Exception as ex:
                syntax_errors_out.append({"file": rel, "language": "XML", "line_number": 0, "error": str(ex)[:200]})
        elif nm in ("build.gradle", "build.gradle.kts"):
            txt, _ = _safe_read_text(p)
            clean_g = _strip_c_style_comments(txt)
            for lno, raw_ln in enumerate(clean_g.splitlines(), 1):
                m = re.search(r"""\b(implementation|api|compileOnly|runtimeOnly|testImplementation)\s*\(?\s*['"]([^'":]+:[^'":]+(?::[^'"]*)?)['"]""", raw_ln)
                if m:
                    scope_g, coord = m.group(1), m.group(2)
                    parts = coord.split(":")
                    name_c = f"{parts[0]}:{parts[1]}"
                    ver_c = parts[2] if len(parts) >= 3 and parts[2] else "managed"
                    deps.append({
                        "ecosystem": "Gradle", "name": name_c, "version_spec": ver_c,
                        "scope": scope_g, "manifest": rel, "source_file": rel,
                        "line_number": lno, "provenance": "documented", "evidence_kind": "manifest_dependency",
                    })
                    _note_fw("Gradle", name_c, rel, lno)
        elif nm == "go.mod":
            txt, _ = _safe_read_text(p)
            for lno, ln in enumerate(txt.splitlines(), 1):
                mm = re.match(r"^\s*module\s+(\S+)", ln)
                if mm:
                    extra_meta["go_module_path"] = mm.group(1)
                    continue
                m = re.match(r"^\s*(?:require\s+)?([a-zA-Z0-9.\-_/]+)\s+(v[0-9][^\s]*)", ln)
                if m:
                    deps.append({
                        "ecosystem": "Go", "name": m.group(1), "version_spec": m.group(2),
                        "manifest": rel, "source_file": rel, "line_number": lno,
                        "provenance": "documented", "evidence_kind": "manifest_dependency",
                    })
                    _note_fw("Go", m.group(1), rel, lno)
        elif nm in ("tsconfig.json", "jsconfig.json"):
            txt, _ = _safe_read_text(p)
            try:
                cleaned_j = re.sub(r",\s*([}\]])", r"\1", _strip_c_style_comments(txt))
                tc = json.loads(cleaned_j)
                co = tc.get("compilerOptions") if isinstance(tc, dict) and isinstance(tc.get("compilerOptions"), dict) else {}
                extra_meta["tsconfig_paths"][rel] = {
                    "baseUrl": str(co.get("baseUrl") or "."),
                    "paths": co.get("paths") if isinstance(co.get("paths"), dict) else {},
                    "strict": bool(co.get("strict", False)),
                    "target": str(co.get("target") or ""),
                }
            except Exception as ex:
                syntax_errors_out.append({"file": rel, "language": "JSONC", "line_number": 0, "error": str(ex)[:200]})

    return deps, sorted(frameworks.values(), key=lambda x: x["framework"]), extra_meta


def _inspect_config_structure(p: Path, rel: str, ext: str) -> dict[str, Any]:
    """Read-only config key/section metadata extractor (NEVER exposes secret values)."""
    txt, _ = _safe_read_text(p, max_bytes=128_000)
    rec: dict[str, Any] = {"file": rel, "format": p.name if not ext else ext.lstrip(".")}
    nm = p.name.lower()
    if nm == "dockerfile":
        froms = re.findall(r"^\s*FROM\s+(\S+)", txt, re.M | re.I)
        exposes = re.findall(r"^\s*EXPOSE\s+([0-9 /tcpud]+)", txt, re.M | re.I)
        users = re.findall(r"^\s*USER\s+(\S+)", txt, re.M | re.I)
        env_keys = re.findall(r"^\s*ENV\s+([A-Za-z_][A-Za-z0-9_]*)", txt, re.M | re.I)
        rec.update({"base_images": froms[:5], "exposed_ports": exposes[:10], "users": users[:5], "env_keys": env_keys[:20]})
    elif ext in (".ini", ".cfg"):
        cp = configparser.ConfigParser(interpolation=None)
        try:
            cp.read_string(txt)
            rec["sections"] = cp.sections()[:20]
        except Exception:
            pass
    elif ext == ".toml":
        try:
            td = tomllib.loads(txt)
            rec["top_level_keys"] = sorted(td.keys())[:20] if isinstance(td, dict) else []
        except Exception:
            pass
    elif nm in (".env.example", "application.properties") or ext == ".properties":
        keys = [m.group(1) for m in re.finditer(r"^\s*([A-Za-z0-9_.-]+)\s*=", txt, re.M)]
        rec["declared_keys"] = keys[:30]
    elif nm in ("tsconfig.json", "jsconfig.json"):
        try:
            cleaned = re.sub(r",\s*([}\]])", r"\1", _strip_c_style_comments(txt))
            tc = json.loads(cleaned)
            co = tc.get("compilerOptions") if isinstance(tc, dict) and isinstance(tc.get("compilerOptions"), dict) else {}
            rec["compiler_option_keys"] = sorted(co.keys())[:25]
        except Exception:
            pass
    elif ext in (".yaml", ".yml", ".json"):
        try:
            obj = json.loads(txt) if ext == ".json" else yaml.safe_load(txt)
            if isinstance(obj, dict):
                rec["top_level_keys"] = sorted(str(k) for k in obj.keys())[:25]
        except Exception:
            pass
    return rec


def analyze_owned_repository(
    root_path: str | Path,
    max_files: int = 400,
    *,
    use_astroid: bool = False,
) -> ApplicationArchitectureReport:
    """
    Comprehensive, strictly read-only application understanding analysis on an owned local repository.
    Extracts languages, frameworks, AST modules (Python, JS/TS, Java, Go), multi-language NetworkX
    import dependency graph & cycles with exact `source_file`/`line_number` citations and explicit
    relationship provenance (`documented` | `inferred` | `unknown`), routes, OpenAPI specs & lints,
    data models, redacted config structures, auth/authz, and non-confirmed structural sinks.
    """
    root = Path(root_path).resolve()
    files, total_discovered, files_truncated = _iter_repo_files(root, max_files=max_files)
    lang_counts: Counter[str] = Counter()
    modules: list[dict[str, Any]] = []
    routes: list[dict[str, Any]] = []
    openapi_specs: list[dict[str, Any]] = []
    openapi_lints: list[dict[str, Any]] = []
    data_models: list[dict[str, Any]] = []
    auth_mechanisms: list[dict[str, Any]] = []
    authz_policies: list[dict[str, Any]] = []
    sinks: list[dict[str, Any]] = []
    config_files: list[dict[str, Any]] = []
    security_controls_observed: set[str] = set()
    syntax_errors: list[dict[str, Any]] = []
    unsupported_languages: list[dict[str, Any]] = []
    symbol_defs: dict[str, list[tuple[str, int]]] = defaultdict(list)

    deps, frameworks, extra_meta = _extract_manifest_dependencies(root, files, syntax_errors)
    fw_seen = {f["framework"] for f in frameworks}

    astroid_mod = None
    if use_astroid:
        try:
            import astroid as _astroid  # noqa: PLC0415
            astroid_mod = _astroid
        except Exception:
            astroid_mod = None

    try:
        for p in files:
            rel = str(p.relative_to(root))
            ext = p.suffix.lower()
            nm = p.name.lower()
            lang = EXT_TO_LANG.get(ext)
            if lang:
                lang_counts[lang] += 1
                if ext not in ANALYZED_CODE_EXTS and ext not in NON_CODE_SKIP_UNSUPPORTED_EXTS:
                    unsupported_languages.append({
                        "file": rel, "extension": ext, "language": lang,
                        "status": "language_recognized_no_structural_parser",
                    })
            elif ext and ext not in NON_CODE_SKIP_UNSUPPORTED_EXTS:
                unsupported_languages.append({"file": rel, "extension": ext, "status": "unsupported_for_ast_analysis"})

            if ext == ".py":
                txt, was_trunc = _safe_read_text(p)
                if was_trunc:
                    syntax_errors.append({"file": rel, "language": "Python", "line_number": 0, "error": "File exceeded max_bytes read cap; AST parse skipped"})
                    continue
                if not txt.strip():
                    modules.append({
                        "module": rel[:-3].replace("/", "."), "file": rel, "language": "Python",
                        "imports": [], "import_sites": [], "classes_count": 0, "functions_count": 0,
                        "routes_count": 0, "syntax_valid": True,
                    })
                    continue
                py = _analyze_python_file(rel, txt, astroid_mod=astroid_mod)
                if not py["syntax_valid"]:
                    syntax_errors.append({
                        "file": rel, "language": "Python",
                        "line_number": py.get("syntax_line", 0),
                        "offset": py.get("syntax_offset", 0),
                        "error": py.get("syntax_error", "SyntaxError"),
                    })
                for sym_k, lno in py.get("top_level_symbols", []):
                    symbol_defs[sym_k].append((rel, lno))
                modules.append({
                    "module": py["module"], "file": rel, "language": "Python",
                    "imports": sorted(set(py["imports"])),
                    "import_sites": py["import_sites"][:80],
                    "classes_count": len(py["classes"]),
                    "functions_count": len(py["functions"]),
                    "routes_count": len(py["routes"]),
                    "classes": py["classes"][:25],
                    "functions": py["functions"][:40],
                    "router_mounts": py["router_mounts"][:20],
                    "astroid_resolved_bases": py["astroid_resolved_bases"],
                    "syntax_valid": py["syntax_valid"],
                })
                routes.extend(py["routes"])
                data_models.extend(py["data_models"])
                auth_mechanisms.extend(py["auth_mechanisms"])
                authz_policies.extend(py["authz_policies"])
                sinks.extend(py["sinks"])
                security_controls_observed.update(py["security_controls"])
                imp_set = {i.split(".")[0].lower() for i in py["imports"]}
                for mod_key, fname in (("fastapi", "FastAPI"), ("flask", "Flask"), ("django", "Django"), ("starlette", "Starlette"), ("sqlalchemy", "SQLAlchemy"), ("pydantic", "Pydantic")):
                    if mod_key in imp_set and fname not in fw_seen:
                        imp_line = next((s["line_number"] for s in py["import_sites"] if s["module"].split(".")[0].lower() == mod_key), 1)
                        frameworks.append({
                            "framework": fname, "language": "Python", "evidence": f"import:{rel}:{imp_line}",
                            "source_file": rel, "line_number": imp_line,
                            "provenance": "inferred", "evidence_kind": "ast_import",
                        })
                        fw_seen.add(fname)

            elif ext in (".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx"):
                txt, _ = _safe_read_text(p)
                if txt.strip():
                    js = _analyze_js_ts_file(rel, txt)
                    if not js["syntax_valid"]:
                        syntax_errors.append({"file": rel, "language": js["language"], "line_number": 0, "error": js["syntax_error"]})
                    for sym_k, lno in js.get("top_level_symbols", []):
                        symbol_defs[sym_k].append((rel, lno))
                    modules.append({
                        "module": js["module"], "file": rel, "language": js["language"],
                        "imports": sorted(set(js["imports"])), "import_sites": js["import_sites"][:60],
                        "classes_count": len(js["classes"]), "functions_count": len(js["functions"]),
                        "routes_count": len(js["routes"]), "syntax_valid": js["syntax_valid"],
                    })
                    routes.extend(js["routes"])
                    data_models.extend(js["data_models"])
                    auth_mechanisms.extend(js["auth_mechanisms"])
                    authz_policies.extend(js["authz_policies"])
                    sinks.extend(js["sinks"])
                    for fw_nm in js.get("frameworks_hit", []):
                        if fw_nm not in fw_seen:
                            frameworks.append({
                                "framework": fw_nm, "language": js["language"], "evidence": f"route:{rel}",
                                "source_file": rel, "line_number": js["routes"][0]["line"] if js["routes"] else 1,
                                "provenance": "inferred", "evidence_kind": "route_or_decorator",
                            })
                            fw_seen.add(fw_nm)

            elif ext == ".java":
                txt, _ = _safe_read_text(p)
                if txt.strip():
                    jv = _analyze_java_file(rel, txt)
                    if not jv["syntax_valid"]:
                        syntax_errors.append({"file": rel, "language": "Java", "line_number": 0, "error": jv["syntax_error"]})
                    for sym_k, lno in jv.get("top_level_symbols", []):
                        symbol_defs[sym_k].append((rel, lno))
                    modules.append({
                        "module": jv["module"], "file": rel, "language": "Java",
                        "imports": sorted(set(jv["imports"])), "import_sites": jv["import_sites"][:60],
                        "classes_count": len(jv["classes"]), "functions_count": 0,
                        "routes_count": len(jv["routes"]), "syntax_valid": jv["syntax_valid"],
                    })
                    routes.extend(jv["routes"])
                    data_models.extend(jv["data_models"])
                    auth_mechanisms.extend(jv["auth_mechanisms"])
                    authz_policies.extend(jv["authz_policies"])
                    sinks.extend(jv["sinks"])
                    for fw_nm in jv.get("frameworks_hit", []):
                        if fw_nm not in fw_seen:
                            frameworks.append({
                                "framework": fw_nm, "language": "Java", "evidence": f"annotation:{rel}",
                                "source_file": rel, "line_number": jv["classes"][0]["line"] if jv["classes"] else 1,
                                "provenance": "inferred", "evidence_kind": "java_annotation",
                            })
                            fw_seen.add(fw_nm)

            elif ext == ".go":
                txt, _ = _safe_read_text(p)
                if txt.strip():
                    go_i = _analyze_go_file(rel, txt)
                    modules.append({
                        "module": go_i["module"], "file": rel, "language": "Go",
                        "imports": sorted(set(go_i["imports"])), "import_sites": go_i["import_sites"][:40],
                        "classes_count": 0, "functions_count": 0, "routes_count": len(go_i["routes"]),
                        "syntax_valid": go_i["syntax_valid"],
                    })
                    routes.extend(go_i["routes"])
                    data_models.extend(go_i["data_models"])

            elif ext == ".sql":
                txt, _ = _safe_read_text(p)
                sql_models = _analyze_sql_file(rel, txt)
                data_models.extend(sql_models)
                for sm in sql_models:
                    symbol_defs[f"sql_table:{sm['name']}"].append((rel, sm["line"]))

            elif ext in (".yaml", ".yml", ".json"):
                spec = parse_openapi_document(p, syntax_errors_out=syntax_errors, rel_path=rel)
                if spec:
                    openapi_specs.append(spec)
                    data_models.extend(spec.get("schema_models") or [])
                    lints = lint_openapi_spec_defensively(spec)
                    openapi_lints.extend(lints)
                elif nm in ("tsconfig.json", "jsconfig.json") or any(k in nm for k in ("config", "settings", "compose", "policy", "manifest", "openapi", "swagger")):
                    config_files.append(_inspect_config_structure(p, rel, ext))
            elif nm in ("dockerfile", ".env.example", "application.properties") or ext in (".ini", ".cfg", ".toml", ".service", ".properties"):
                config_files.append(_inspect_config_structure(p, rel, ext))
    finally:
        # Guarantee zero Astroid global cache retention in long-lived processes!
        if astroid_mod is not None:
            try:
                astroid_mod.MANAGER.clear_cache()
            except Exception:
                pass

    # Build Multi-Language NetworkX Module Dependency Graph with Exact Citations & Provenance
    import networkx as _nx
    g = _nx.DiGraph()
    mod_to_file: dict[str, str] = {}
    py_local_mods: set[str] = set()
    py_suffix_map: dict[str, list[str]] = defaultdict(list)
    java_local_mods: set[str] = set()
    js_file_to_mod: dict[str, str] = {}

    root_pkg_prefix = root.name
    for m in modules:
        mn = m["module"]
        g.add_node(mn)
        mod_to_file[mn] = m["file"]
        if m["language"] == "Python":
            py_local_mods.add(mn)
            parts = mn.split(".")
            for i in range(len(parts)):
                py_suffix_map[".".join(parts[i:])].append(mn)
            # Also register root-name-prefixed alias (e.g. `v8_intelligence.app_understanding` -> `app_understanding`)
            py_suffix_map[f"{root_pkg_prefix}.{mn}"].append(mn)
            if mn.endswith(".__init__"):
                pkg_only = mn[: -len(".__init__")]
                py_suffix_map[pkg_only].append(mn)
                py_suffix_map[f"{root_pkg_prefix}.{pkg_only}"].append(mn)
        elif m["language"] == "Java":
            java_local_mods.add(mn)
        elif m["language"] in ("JavaScript", "TypeScript"):
            fp_norm = m["file"].replace("\\", "/")
            js_file_to_mod[fp_norm] = mn
            stem_no_ext = re.sub(r"\.(?:tsx|ts|jsx|js|mjs|cjs)$", "", fp_norm)
            js_file_to_mod[stem_no_ext] = mn
            if stem_no_ext.endswith("/index"):
                js_file_to_mod[stem_no_ext[: -len("/index")]] = mn

    edge_list: list[dict[str, Any]] = []
    missing_local_refs: list[dict[str, Any]] = []
    declared_dep_names = {d["name"].lower().split(":")[0] for d in deps}

    def _add_graph_edge(src_m: str, tgt_m: str, src_file: str, line_no: int, prov: str, ev_kind: str) -> None:
        if tgt_m and tgt_m != src_m and not g.has_edge(src_m, tgt_m):
            g.add_edge(src_m, tgt_m)
            edge_list.append({
                "source": src_m,
                "target": tgt_m,
                "source_file": src_file,
                "target_file": mod_to_file.get(tgt_m, ""),
                "line_number": line_no,
                "provenance": prov,
                "evidence_kind": ev_kind,
            })

    for m in modules:
        src_mod = m["module"]
        src_file = m["file"]
        lang = m["language"]
        sites = m.get("import_sites") or [{"module": imp, "names": [], "line_number": 1, "is_relative": imp.startswith("."), "level": len(imp) - len(imp.lstrip("."))} for imp in m.get("imports", [])]

        if lang == "Python":
            for s in sites:
                raw_imp = str(s.get("module") or "")
                line_no = int(s.get("line_number") or 1)
                level = int(s.get("level") or (len(raw_imp) - len(raw_imp.lstrip("."))))
                imp_clean = raw_imp.lstrip(".")
                names = list(s.get("names") or [])

                if level > 0:
                    # Relative import: walk up `level - 1` packages from current module's package
                    src_parts = src_mod.split(".")
                    pkg_parts = src_parts[:-1] if not src_mod.endswith(".__init__") else src_parts[:-1]
                    up = level - 1
                    if up > len(pkg_parts):
                        missing_local_refs.append({
                            "source": src_mod, "source_file": src_file, "line_number": line_no,
                            "unresolved_relative_import": raw_imp, "provenance": "unknown", "evidence_kind": "relative_import_above_root",
                        })
                        continue
                    base_pkg = pkg_parts[: len(pkg_parts) - up] if up > 0 else list(pkg_parts)
                    if imp_clean:
                        cand = ".".join(base_pkg + [imp_clean]) if base_pkg else imp_clean
                        if cand in py_local_mods:
                            _add_graph_edge(src_mod, cand, src_file, line_no, "documented", "python_relative_import")
                        elif f"{cand}.__init__" in py_local_mods:
                            _add_graph_edge(src_mod, f"{cand}.__init__", src_file, line_no, "documented", "python_relative_import")
                        else:
                            missing_local_refs.append({
                                "source": src_mod, "source_file": src_file, "line_number": line_no,
                                "unresolved_relative_import": raw_imp, "provenance": "unknown", "evidence_kind": "unresolved_relative_import",
                            })
                    elif names:
                        for nm in names:
                            cand = ".".join(base_pkg + [nm]) if base_pkg else nm
                            if cand in py_local_mods:
                                _add_graph_edge(src_mod, cand, src_file, line_no, "documented", "python_relative_import")
                            elif f"{cand}.__init__" in py_local_mods:
                                _add_graph_edge(src_mod, f"{cand}.__init__", src_file, line_no, "documented", "python_relative_import")
                    continue

                if not imp_clean:
                    continue
                if imp_clean in py_local_mods:
                    _add_graph_edge(src_mod, imp_clean, src_file, line_no, "documented", "python_exact_local_import")
                    continue
                # Try package-prefix / suffix match (handles `from nexus.v8_intelligence.app_understanding import ...` when scanning `nexus/v8_intelligence`!)
                matched_tgt = None
                imp_parts = imp_clean.split(".")
                for start_i in range(len(imp_parts)):
                    sub_key = ".".join(imp_parts[start_i:])
                    cands = py_suffix_map.get(sub_key) or []
                    non_self = [c for c in cands if c != src_mod]
                    if len(non_self) == 1:
                        matched_tgt = non_self[0]
                        prov_t = "documented" if start_i == 0 or sub_key.startswith(f"{root_pkg_prefix}.") else "inferred"
                        _add_graph_edge(src_mod, matched_tgt, src_file, line_no, prov_t, "python_qualified_local_import")
                        break
                if matched_tgt is None and imp_parts[0] == root_pkg_prefix and len(imp_parts) > 1:
                    # Also check imported names as submodules (`from nexus.v8_intelligence import app_understanding`)
                    for nm in names:
                        cands = py_suffix_map.get(nm) or []
                        non_self = [c for c in cands if c != src_mod]
                        if len(non_self) == 1:
                            _add_graph_edge(src_mod, non_self[0], src_file, line_no, "documented", "python_qualified_local_import")

        elif lang in ("JavaScript", "TypeScript"):
            src_dir = Path(src_file).parent
            for s in sites:
                spec = str(s.get("module") or "")
                line_no = int(s.get("line_number") or 1)
                if spec.startswith("."):
                    rel_norm = (src_dir / spec).as_posix()
                    # Normalize `..` manually without filesystem escape
                    parts_n: list[str] = []
                    for seg in rel_norm.split("/"):
                        if seg in ("", "."):
                            continue
                        if seg == ".." and parts_n:
                            parts_n.pop()
                        elif seg != "..":
                            parts_n.append(seg)
                    cand_key = "/".join(parts_n)
                    tgt = js_file_to_mod.get(cand_key)
                    if tgt:
                        _add_graph_edge(src_mod, tgt, src_file, line_no, "documented", "js_ts_relative_import")
                    else:
                        missing_local_refs.append({
                            "source": src_mod, "source_file": src_file, "line_number": line_no,
                            "unresolved_relative_import": spec, "provenance": "unknown", "evidence_kind": "unresolved_js_ts_import",
                        })
                else:
                    # Check tsconfig.json paths alias resolution
                    for tc_info in (extra_meta.get("tsconfig_paths") or {}).values():
                        for alias_pat, targets in (tc_info.get("paths") or {}).items():
                            pfx = alias_pat.rstrip("*")
                            if pfx and spec.startswith(pfx) and isinstance(targets, list) and targets:
                                rest = spec[len(pfx):]
                                mapped = str(targets[0]).replace("*", rest).lstrip("./")
                                tgt = js_file_to_mod.get(mapped)
                                if tgt:
                                    _add_graph_edge(src_mod, tgt, src_file, line_no, "documented", "tsconfig_path_alias")

        elif lang == "Java":
            for s in sites:
                spec = str(s.get("module") or "")
                line_no = int(s.get("line_number") or 1)
                if spec in java_local_mods:
                    _add_graph_edge(src_mod, spec, src_file, line_no, "documented", "java_exact_import")

    # Deduplicate & summarize duplicate definitions (module-scoped + route-scoped + OpenAPI operationId)
    duplicate_defs: list[dict[str, Any]] = []
    for sym, locs in sorted(symbol_defs.items()):
        if len(locs) > 1:
            duplicate_defs.append({
                "symbol": sym,
                "count": len(locs),
                "files": sorted({f for f, _ in locs})[:10],
                "locations": [{"file": f, "line": ln} for f, ln in locs[:10]],
            })
    route_key_counts = Counter((r["method"], r["canonical_path"]) for r in routes if r["method"] != "ANY")
    for (rm, rp), cnt in sorted(route_key_counts.items()):
        if cnt > 1:
            locs = [{"file": r["file"], "line": r["line"]} for r in routes if r["method"] == rm and r["canonical_path"] == rp]
            duplicate_defs.append({
                "symbol": f"route:{rm} {rp}", "count": cnt,
                "files": sorted({x["file"] for x in locs})[:10], "locations": locs[:10],
            })

    cycles: list[list[str]] = []
    try:
        for i, cyc in enumerate(_nx.simple_cycles(g)):
            if i >= 20:
                break
            cycles.append(cyc)
    except Exception:
        pass

    in_deg = sorted(g.in_degree(), key=lambda x: -x[1])[:10]
    out_deg = sorted(g.out_degree(), key=lambda x: -x[1])[:10]

    # OpenAPI vs AST route alignment (supports both raw path and server-prefix path)
    code_route_keys = {(r["method"], r["canonical_path"]) for r in routes if r["method"] != "ANY"}
    spec_route_keys = set()
    spec_alt_map: dict[tuple[str, str], tuple[str, str]] = {}
    for sp in openapi_specs:
        for op in sp.get("operations", []):
            k1 = (op["method"], op["canonical_path"])
            k2 = (op["method"], op.get("canonical_full_path") or op["canonical_path"])
            if k2 in code_route_keys:
                spec_route_keys.add(k2)
            else:
                spec_route_keys.add(k1)
                spec_alt_map[k1] = k2

    matched = sorted(code_route_keys & spec_route_keys)
    undocumented_shadow = sorted(code_route_keys - spec_route_keys) if spec_route_keys else []
    unimplemented_spec = sorted(spec_route_keys - code_route_keys) if spec_route_keys else []
    openapi_alignment = {
        "specs_parsed": len(openapi_specs),
        "code_routes_count": len(code_route_keys),
        "spec_operations_count": len(spec_route_keys),
        "matched_count": len(matched),
        "matched_routes": [f"{m} {p}" for m, p in matched],
        "undocumented_shadow_routes": [f"{m} {p}" for m, p in undocumented_shadow],
        "unimplemented_spec_routes": [f"{m} {p}" for m, p in unimplemented_spec],
    }

    mech_summary: dict[str, list[str]] = defaultdict(list)
    for am in auth_mechanisms:
        if am["file"] not in mech_summary[am["mechanism"]]:
            mech_summary[am["mechanism"]].append(am["file"])
    auth_routes_count = sum(1 for r in routes if r.get("authenticated_hint"))
    unauth_mutating = [
        f"{r['method']} {r['path']} ({r['file']}:{r['line']})"
        for r in routes
        if r["method"] in ("POST", "PUT", "PATCH", "DELETE") and not r.get("authenticated_hint")
    ]

    # Component relationships — EVERY entry carries source_file, line_number, provenance, evidence_kind!
    comp_rels: list[dict[str, Any]] = []
    for r in routes[:100]:
        comp_rels.append({
            "from": f"route:{r['method']} {r['path']}",
            "relation": "handled_by",
            "to": f"module:{r['file']}::{r['handler']}",
            "source_file": r["file"],
            "line_number": int(r.get("line") or 0),
            "provenance": "documented",
            "evidence_kind": f"route_declaration:{r.get('framework','')}",
        })
        if r.get("auth_controls"):
            for ac in r["auth_controls"]:
                ac_prov = "documented" if ac.startswith(("decorator:", "annotation:", "depends:", "router_dep:")) else "inferred"
                comp_rels.append({
                    "from": f"route:{r['method']} {r['path']}",
                    "relation": "protected_by",
                    "to": ac,
                    "source_file": r["file"],
                    "line_number": int(r.get("line") or 0),
                    "provenance": ac_prov,
                    "evidence_kind": "auth_control",
                })
        elif r["method"] in ("POST", "PUT", "PATCH", "DELETE"):
            comp_rels.append({
                "from": f"route:{r['method']} {r['path']}",
                "relation": "auth_status",
                "to": "unknown:no_static_auth_control_detected",
                "source_file": r["file"],
                "line_number": int(r.get("line") or 0),
                "provenance": "unknown",
                "evidence_kind": "missing_static_auth_signal",
            })
    for dm in data_models[:50]:
        comp_rels.append({
            "from": f"module:{dm['file']}",
            "relation": "defines_model",
            "to": f"model:{dm['name']}",
            "source_file": dm["file"],
            "line_number": int(dm.get("line") or 0),
            "provenance": "documented",
            "evidence_kind": f"model_declaration:{dm.get('kind','')}",
        })
    for sp in openapi_specs[:10]:
        for op in (sp.get("operations") or [])[:25]:
            k = (op["method"], op["canonical_path"])
            in_code = k in code_route_keys or (op["method"], op.get("canonical_full_path")) in code_route_keys
            comp_rels.append({
                "from": f"openapi:{sp['file']}",
                "relation": "specifies_route" if in_code else "unimplemented_spec_route",
                "to": f"route:{op['method']} {op['path']}",
                "source_file": sp["file"],
                "line_number": 1,
                "provenance": "documented" if in_code else "unknown",
                "evidence_kind": "openapi_alignment",
            })

    prov_counts: Counter[str] = Counter()
    for grp in (edge_list, comp_rels, missing_local_refs, deps):
        for item in grp:
            prov_counts[str(item.get("provenance") or "unknown")] += 1

    return ApplicationArchitectureReport(
        root_path=str(root),
        files_scanned=len(files),
        languages=dict(lang_counts),
        frameworks=frameworks,
        dependencies=deps[:300],
        modules=modules[:300],
        module_dependency_graph={
            "nodes_count": g.number_of_nodes(),
            "edges_count": g.number_of_edges(),
            "circular_dependencies_count": len(cycles),
            "circular_dependencies": cycles,
            "top_fan_in_modules": [{"module": m, "in_degree": d} for m, d in in_deg if d > 0],
            "top_fan_out_modules": [{"module": m, "out_degree": d} for m, d in out_deg if d > 0],
            "edges_sample": edge_list[:150],
        },
        routes=routes[:300],
        openapi_specs=[{k: v for k, v in sp.items() if k != "schema_models"} for sp in openapi_specs],
        openapi_alignment=openapi_alignment,
        openapi_lint_findings=openapi_lints,
        data_models=data_models[:200],
        configuration_architecture={
            "config_files": config_files[:100],
            "security_controls_observed": sorted(security_controls_observed),
            "tsconfig_metadata": extra_meta.get("tsconfig_paths") or {},
        },
        authentication_architecture={
            "mechanisms": {k: v[:10] for k, v in mech_summary.items()},
            "routes_total": len(routes),
            "routes_with_auth_signal": auth_routes_count,
            "unauthenticated_mutating_routes": unauth_mutating[:50],
        },
        authorization_architecture={
            "policy_checks_count": len(authz_policies),
            "policy_checks_sample": authz_policies[:60],
        },
        source_to_sink_observations=sinks[:150],
        component_relationships=comp_rels[:250],
        read_only_guarantee=True,
        structural_observations_are_not_confirmed_vulnerabilities=True,
        syntax_errors=syntax_errors[:50],
        duplicate_definitions=duplicate_defs[:100],
        missing_local_references=missing_local_refs[:100],
        unsupported_languages=unsupported_languages[:100],
        relationship_provenance_summary={
            "documented": int(prov_counts.get("documented", 0)),
            "inferred": int(prov_counts.get("inferred", 0)),
            "unknown": int(prov_counts.get("unknown", 0)),
        },
        files_truncated=files_truncated,
        total_files_discovered=total_discovered,
    )
