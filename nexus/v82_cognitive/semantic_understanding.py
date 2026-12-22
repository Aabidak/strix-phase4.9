"""
Hybrid STRIX v8.2 — Phase 8.2.2: Multi-Language Semantic Application Understanding.

Uses lazy-loaded Tree-sitter (0.27.0+) grammars with deterministic structural parsing across:
  Python, JavaScript, TypeScript, Java, Go, PHP, C, C++, SQL, JSON, YAML, and OpenAPI specs.

Strict guarantees:
  - Strictly read-only inspection of owned source files and benign fixtures.
  - Preserves exact file paths and 1-based line numbers for every extracted element.
  - Explicitly distinguishes `observed_relationships` (direct syntax edges) from
    `inferred_relationships` (heuristic cross-file symbol/handler linkages).
  - Structural findings are NEVER presented as confirmed security vulnerabilities.
  - Zero attack-path generation, zero exploit synthesis, zero code execution.
"""
from __future__ import annotations

import json
import os
import re
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from nexus.v82_cognitive._lazy_deps import lazy_import, redact_text

SUPPORTED_LANGUAGES: dict[str, dict[str, Any]] = {
    "python": {"exts": (".py",), "ts_mod": "tree_sitter_python", "ts_fn": "language"},
    "javascript": {"exts": (".js", ".mjs", ".cjs", ".jsx"), "ts_mod": "tree_sitter_javascript", "ts_fn": "language"},
    "typescript": {"exts": (".ts", ".tsx"), "ts_mod": "tree_sitter_typescript", "ts_fn": "language_typescript"},
    "java": {"exts": (".java",), "ts_mod": "tree_sitter_java", "ts_fn": "language"},
    "go": {"exts": (".go",), "ts_mod": "tree_sitter_go", "ts_fn": "language"},
    "php": {"exts": (".php",), "ts_mod": "tree_sitter_php", "ts_fn": "language_php"},
    "c": {"exts": (".c", ".h"), "ts_mod": "tree_sitter_c", "ts_fn": "language"},
    "cpp": {"exts": (".cpp", ".cc", ".cxx", ".hpp", ".hh"), "ts_mod": "tree_sitter_cpp", "ts_fn": "language"},
    "sql": {"exts": (".sql",), "ts_mod": "tree_sitter_sql", "ts_fn": "language"},
    "json": {"exts": (".json",), "ts_mod": "tree_sitter_json", "ts_fn": "language"},
    "yaml": {"exts": (".yaml", ".yml"), "ts_mod": "tree_sitter_yaml", "ts_fn": "language"},
}

EXT_TO_LANG: dict[str, str] = {}
for _lang, _spec in SUPPORTED_LANGUAGES.items():
    for _ext in _spec["exts"]:
        EXT_TO_LANG[_ext] = _lang

_SKIP_DIRS = frozenset({
    ".git", "__pycache__", "node_modules", ".venv", "venv", ".venv_v82_core",
    ".eval_sandbox", "dist", "build", ".pytest_cache", ".mypy_cache", "target",
})

_PARSER_CACHE: dict[str, Any] = {}


def _get_ts_parser(lang: str) -> tuple[Any | None, str]:
    """Lazily initialize a Tree-sitter parser for `lang`; returns (parser, backend_label)."""
    if lang in _PARSER_CACHE:
        p = _PARSER_CACHE[lang]
        return p, ("tree-sitter" if p is not None else "fallback")

    ts = lazy_import("tree_sitter")
    spec = SUPPORTED_LANGUAGES.get(lang)
    if ts is None or not spec:
        _PARSER_CACHE[lang] = None
        return None, "fallback"
    mod = lazy_import(spec["ts_mod"])
    if mod is None:
        _PARSER_CACHE[lang] = None
        return None, "fallback"
    fn = getattr(mod, spec["ts_fn"], None) or getattr(mod, "language", None)
    if not callable(fn):
        _PARSER_CACHE[lang] = None
        return None, "fallback"
    try:
        language_obj = ts.Language(fn())
        parser = ts.Parser(language_obj)
        _PARSER_CACHE[lang] = parser
        return parser, "tree-sitter"
    except Exception:
        _PARSER_CACHE[lang] = None
        return None, "fallback"


def _node_text(src_bytes: bytes, node: Any) -> str:
    return src_bytes[node.start_byte:node.end_byte].decode("utf-8", errors="replace")


def _walk_nodes(root: Any):
    stack = [root]
    while stack:
        n = stack.pop()
        yield n
        # push children in reverse for pre-order traversal
        for ch in reversed(n.children):
            stack.append(ch)


def _find_first_child_text(src_bytes: bytes, node: Any, types: tuple[str, ...]) -> str:
    for ch in node.children:
        if ch.type in types:
            return _node_text(src_bytes, ch).strip()
    return ""


def _extract_openapi_spec(rel_path: str, text: str, lang: str) -> dict[str, Any] | None:
    """Detect and structurally extract OpenAPI 3.x / Swagger 2.0 specification elements with line numbers."""
    obj = None
    if lang == "json":
        try:
            obj = json.loads(text)
        except Exception:
            return None
    elif lang == "yaml":
        yaml_mod = lazy_import("yaml")
        if yaml_mod is not None:
            try:
                obj = yaml_mod.safe_load(text)
            except Exception:
                return None
    if not isinstance(obj, dict):
        return None
    spec_ver = obj.get("openapi") or obj.get("swagger")
    if not spec_ver or "paths" not in obj or not isinstance(obj.get("paths"), dict):
        return None

    lines = text.splitlines()

    def _find_line(token: str) -> int:
        for idx, ln in enumerate(lines, start=1):
            if token in ln:
                return idx
        return 1

    endpoints = []
    schemas = []
    observed_refs = []
    http_methods = {"get", "post", "put", "delete", "patch", "options", "head"}

    for route_path, methods_obj in (obj.get("paths") or {}).items():
        if not isinstance(methods_obj, dict):
            continue
        rline = _find_line(str(route_path))
        for mname, mspec in methods_obj.items():
            if str(mname).lower() not in http_methods or not isinstance(mspec, dict):
                continue
            op_id = str(mspec.get("operationId") or "")
            summary = str(mspec.get("summary") or mspec.get("description") or "")[:160]
            endpoints.append({
                "method": str(mname).upper(),
                "path": str(route_path),
                "operation_id": op_id,
                "summary": redact_text(summary),
                "file": rel_path,
                "line": rline,
                "provenance": "observed",
            })
            # Extract $ref relationships inside operation
            raw_op = json.dumps(mspec)
            for ref in re.findall(r'"\$ref"\s*:\s*"([^"]+)"', raw_op):
                observed_refs.append({
                    "source": f"{rel_path}:{str(mname).upper()} {route_path}",
                    "target": ref,
                    "kind": "openapi_schema_ref",
                    "file": rel_path,
                    "line": rline,
                    "provenance": "observed",
                })

    comp_schemas = ((obj.get("components") or {}).get("schemas") or {}) if isinstance(obj.get("components"), dict) else {}
    if not comp_schemas and isinstance(obj.get("definitions"), dict):
        comp_schemas = obj["definitions"]
    for sname, sbody in comp_schemas.items():
        sline = _find_line(str(sname))
        props = list((sbody.get("properties") or {}).keys()) if isinstance(sbody, dict) and isinstance(sbody.get("properties"), dict) else []
        schemas.append({
            "name": str(sname),
            "properties": props[:30],
            "file": rel_path,
            "line": sline,
            "provenance": "observed",
        })

    info = obj.get("info") if isinstance(obj.get("info"), dict) else {}
    sec_schemes = list((((obj.get("components") or {}).get("securitySchemes") or {}) if isinstance(obj.get("components"), dict) else {}).keys())
    return {
        "file": rel_path,
        "spec_version": str(spec_ver),
        "title": redact_text(str(info.get("title") or "")),
        "api_version": str(info.get("version") or ""),
        "endpoints": endpoints,
        "schemas": schemas,
        "security_schemes": sec_schemes,
        "observed_refs": observed_refs,
    }


def _analyze_file_treesitter(rel_path: str, lang: str, text: str) -> dict[str, Any]:
    src_bytes = text.encode("utf-8", errors="replace")
    parser, backend = _get_ts_parser(lang)

    symbols: list[dict[str, Any]] = []
    imports: list[dict[str, Any]] = []
    routes: list[dict[str, Any]] = []
    docs: list[dict[str, Any]] = []
    observed_edges: list[dict[str, Any]] = []
    syntax_errors: list[dict[str, Any]] = []
    ast_node_count = 0

    if parser is not None:
        tree = parser.parse(src_bytes)
        root = tree.root_node

        for node in _walk_nodes(root):
            ast_node_count += 1
            ntype = node.type
            sline = node.start_point[0] + 1
            eline = node.end_point[0] + 1

            if ntype == "ERROR" or node.is_missing:
                if len(syntax_errors) < 20:
                    syntax_errors.append({
                        "file": rel_path,
                        "line": sline,
                        "column": node.start_point[1] + 1,
                        "kind": "missing_token" if node.is_missing else "syntax_error",
                        "snippet": redact_text(_node_text(src_bytes, node)[:80]),
                    })
                continue

            # Comments / docstrings
            if ntype in ("comment", "line_comment", "block_comment") and len(docs) < 25:
                ctext = _node_text(src_bytes, node).strip()
                if len(ctext) >= 8 and any(k in ctext for k in ("/**", "///", "# ", "//", "--", "/*", '"""')):
                    docs.append({"file": rel_path, "line": sline, "text": redact_text(ctext[:180])})

            # Language-specific symbol & import extraction
            if lang == "python":
                if ntype in ("class_definition", "function_definition"):
                    name = _find_first_child_text(src_bytes, node, ("identifier",))
                    if name:
                        symbols.append({"kind": "class" if ntype == "class_definition" else "function", "name": name, "file": rel_path, "start_line": sline, "end_line": eline, "language": lang})
                    # Docstring check
                    body = next((c for c in node.children if c.type == "block"), None)
                    if body and body.children:
                        first_stmt = body.children[0]
                        if first_stmt.type == "expression_statement" and first_stmt.children and first_stmt.children[0].type == "string":
                            docs.append({"file": rel_path, "line": first_stmt.start_point[0] + 1, "symbol": name, "text": redact_text(_node_text(src_bytes, first_stmt.children[0]).strip("\"' \n")[:180])})
                elif ntype in ("import_statement", "import_from_statement"):
                    txt = _node_text(src_bytes, node).strip()
                    m = re.match(r"from\s+([A-Za-z0-9_.]+)\s+import|import\s+([A-Za-z0-9_.]+)", txt)
                    if m:
                        mod = m.group(1) or m.group(2)
                        imports.append({"module": mod, "file": rel_path, "line": sline})
                        observed_edges.append({"source": rel_path, "target": mod, "kind": "import", "file": rel_path, "line": sline, "provenance": "observed"})
                elif ntype == "decorator":
                    dtxt = _node_text(src_bytes, node)
                    rm = re.search(r"\.(get|post|put|delete|patch|route)\(\s*[\"']([^\"']+)[\"']", dtxt)
                    if rm:
                        routes.append({"method": rm.group(1).upper(), "path": rm.group(2), "file": rel_path, "line": sline, "language": lang, "provenance": "observed"})

            elif lang in ("javascript", "typescript"):
                if ntype in ("function_declaration", "class_declaration", "interface_declaration", "method_definition"):
                    name = _find_first_child_text(src_bytes, node, ("identifier", "type_identifier", "property_identifier"))
                    if name:
                        kind_map = {"function_declaration": "function", "class_declaration": "class", "interface_declaration": "interface", "method_definition": "method"}
                        symbols.append({"kind": kind_map.get(ntype, ntype), "name": name, "file": rel_path, "start_line": sline, "end_line": eline, "language": lang})
                elif ntype == "import_statement":
                    txt = _node_text(src_bytes, node)
                    im = re.search(r"from\s+[\"']([^\"']+)[\"']", txt)
                    if im:
                        imports.append({"module": im.group(1), "file": rel_path, "line": sline})
                        observed_edges.append({"source": rel_path, "target": im.group(1), "kind": "import", "file": rel_path, "line": sline, "provenance": "observed"})
                elif ntype == "call_expression":
                    ctxt = _node_text(src_bytes, node)
                    rm = re.match(r"^(?:app|router)\.(get|post|put|delete|patch)\(\s*[\"']([^\"']+)[\"']", ctxt.strip())
                    if rm:
                        routes.append({"method": rm.group(1).upper(), "path": rm.group(2), "file": rel_path, "line": sline, "language": lang, "provenance": "observed"})

            elif lang == "java":
                if ntype in ("class_declaration", "interface_declaration", "method_declaration"):
                    name = _find_first_child_text(src_bytes, node, ("identifier",))
                    if name:
                        symbols.append({"kind": ntype.replace("_declaration", ""), "name": name, "file": rel_path, "start_line": sline, "end_line": eline, "language": lang})
                elif ntype == "import_declaration":
                    txt = _node_text(src_bytes, node)
                    im = re.search(r"import\s+(?:static\s+)?([A-Za-z0-9_.*]+)", txt)
                    if im:
                        imports.append({"module": im.group(1), "file": rel_path, "line": sline})
                        observed_edges.append({"source": rel_path, "target": im.group(1), "kind": "import", "file": rel_path, "line": sline, "provenance": "observed"})
                elif ntype == "annotation":
                    atxt = _node_text(src_bytes, node)
                    rm = re.search(r"@(Get|Post|Put|Delete|Patch|Request)Mapping\(\s*(?:value\s*=\s*)?[\"']([^\"']+)[\"']", atxt)
                    if rm:
                        routes.append({"method": rm.group(1).upper(), "path": rm.group(2), "file": rel_path, "line": sline, "language": lang, "provenance": "observed"})

            elif lang == "go":
                if ntype in ("function_declaration", "method_declaration"):
                    name = _find_first_child_text(src_bytes, node, ("identifier", "field_identifier"))
                    if name:
                        symbols.append({"kind": ntype.replace("_declaration", ""), "name": name, "file": rel_path, "start_line": sline, "end_line": eline, "language": lang})
                elif ntype == "type_spec":
                    name = _find_first_child_text(src_bytes, node, ("type_identifier",))
                    if name:
                        symbols.append({"kind": "type", "name": name, "file": rel_path, "start_line": sline, "end_line": eline, "language": lang})
                elif ntype == "import_spec":
                    txt = _node_text(src_bytes, node)
                    im = re.search(r'"([^"]+)"', txt)
                    if im:
                        imports.append({"module": im.group(1), "file": rel_path, "line": sline})
                        observed_edges.append({"source": rel_path, "target": im.group(1), "kind": "import", "file": rel_path, "line": sline, "provenance": "observed"})
                elif ntype == "call_expression":
                    ctxt = _node_text(src_bytes, node)
                    rm = re.match(r"^(?:http|mux|r|router)\.(HandleFunc|GET|POST|PUT|DELETE)\(\s*\"([^\"]+)\"", ctxt.strip())
                    if rm:
                        routes.append({"method": rm.group(1).upper().replace("HANDLEFUNC", "ANY"), "path": rm.group(2), "file": rel_path, "line": sline, "language": lang, "provenance": "observed"})

            elif lang == "php":
                if ntype in ("class_declaration", "interface_declaration", "function_definition", "method_declaration"):
                    name = _find_first_child_text(src_bytes, node, ("name",))
                    if name:
                        symbols.append({"kind": ntype.split("_")[0], "name": name, "file": rel_path, "start_line": sline, "end_line": eline, "language": lang})
                elif ntype == "namespace_use_clause":
                    txt = _node_text(src_bytes, node).strip()
                    if txt:
                        imports.append({"module": txt, "file": rel_path, "line": sline})
                        observed_edges.append({"source": rel_path, "target": txt, "kind": "use", "file": rel_path, "line": sline, "provenance": "observed"})

            elif lang in ("c", "cpp"):
                if ntype == "function_definition":
                    ftxt = _node_text(src_bytes, node).split("{", 1)[0]
                    fm = re.search(r"([A-Za-z_][A-Za-z0-9_:~]*)\s*\(", ftxt)
                    if fm:
                        symbols.append({"kind": "function", "name": fm.group(1), "file": rel_path, "start_line": sline, "end_line": eline, "language": lang})
                elif ntype in ("struct_specifier", "class_specifier"):
                    name = _find_first_child_text(src_bytes, node, ("type_identifier",))
                    if name:
                        symbols.append({"kind": ntype.split("_")[0], "name": name, "file": rel_path, "start_line": sline, "end_line": eline, "language": lang})
                elif ntype == "preproc_include":
                    txt = _node_text(src_bytes, node)
                    im = re.search(r'[<"]([^>"]+)[>"]', txt)
                    if im:
                        imports.append({"module": im.group(1), "file": rel_path, "line": sline})
                        observed_edges.append({"source": rel_path, "target": im.group(1), "kind": "include", "file": rel_path, "line": sline, "provenance": "observed"})

            elif lang == "sql":
                if ntype in ("create_table", "create_table_statement", "create_view", "create_index"):
                    stxt = _node_text(src_bytes, node)
                    tm = re.search(r"(?i)create\s+(?:or\s+replace\s+)?(?:temp\s+)?(table|view|index)\s+(?:if\s+not\s+exists\s+)?([A-Za-z0-9_.\"`]+)", stxt)
                    if tm:
                        tname = tm.group(2).strip('"`')
                        symbols.append({"kind": f"sql_{tm.group(1).lower()}", "name": tname, "file": rel_path, "start_line": sline, "end_line": eline, "language": lang})
                    for fk in re.finditer(r"(?i)references\s+([A-Za-z0-9_.\"`]+)", stxt):
                        observed_edges.append({"source": rel_path, "target": fk.group(1).strip('"`'), "kind": "sql_foreign_key", "file": rel_path, "line": sline, "provenance": "observed"})

            elif lang == "json":
                if ntype == "pair" and node.parent and node.parent.parent and node.parent.parent.type == "document":
                    ktxt = _find_first_child_text(src_bytes, node, ("string",)).strip('"')
                    if ktxt and len(symbols) < 40:
                        symbols.append({"kind": "json_top_key", "name": ktxt, "file": rel_path, "start_line": sline, "end_line": eline, "language": lang})

            elif lang == "yaml":
                if ntype == "block_mapping_pair" and node.start_point[1] == 0:
                    ktxt = _node_text(src_bytes, node).split(":", 1)[0].strip()
                    if ktxt and len(symbols) < 40:
                        symbols.append({"kind": "yaml_top_key", "name": ktxt, "file": rel_path, "start_line": sline, "end_line": eline, "language": lang})

        # Fallback regex for SQL CREATE TABLE if tree-sitter-sql node type differs across grammar releases
        if lang == "sql" and not symbols:
            for idx, ln in enumerate(text.splitlines(), start=1):
                tm = re.search(r"(?i)create\s+(?:table|view)\s+(?:if\s+not\s+exists\s+)?([A-Za-z0-9_.\"`]+)", ln)
                if tm:
                    symbols.append({"kind": "sql_table", "name": tm.group(1).strip('"`'), "file": rel_path, "start_line": idx, "end_line": idx, "language": lang})
                fk = re.search(r"(?i)references\s+([A-Za-z0-9_.\"`]+)", ln)
                if fk:
                    observed_edges.append({"source": rel_path, "target": fk.group(1).strip('"`'), "kind": "sql_foreign_key", "file": rel_path, "line": idx, "provenance": "observed"})

    openapi_info = _extract_openapi_spec(rel_path, text, lang) if lang in ("yaml", "json") else None
    if openapi_info:
        routes.extend(openapi_info["endpoints"])
        observed_edges.extend(openapi_info["observed_refs"])

    return {
        "file": rel_path,
        "language": lang,
        "parser_backend": backend,
        "line_count": len(text.splitlines()),
        "ast_node_count": ast_node_count,
        "symbols": symbols,
        "imports": imports,
        "routes": routes,
        "docs": docs,
        "openapi": openapi_info,
        "observed_relationships": observed_edges,
        "syntax_errors": syntax_errors,
    }


def _find_cycles(adj: dict[str, set[str]]) -> list[list[str]]:
    visited: set[str] = set()
    in_stack: set[str] = set()
    stack: list[str] = []
    cycles: list[list[str]] = []

    def dfs(u: str) -> None:
        visited.add(u)
        in_stack.add(u)
        stack.append(u)
        for v in sorted(adj.get(u, ())):
            if v not in visited:
                dfs(v)
            elif v in in_stack:
                idx = stack.index(v)
                cyc = stack[idx:] + [v]
                if len(cycles) < 25:
                    cycles.append(cyc)
        stack.pop()
        in_stack.remove(u)

    for node in sorted(adj.keys()):
        if node not in visited:
            dfs(node)
    return cycles


def analyze_multilang_source(
    root_dir: str | Path,
    *,
    max_files: int = 300,
    max_file_bytes: int = 512_000,
) -> dict[str, Any]:
    """
    Perform strictly read-only Tree-sitter multi-language structural comprehension of an owned directory.
    Explicitly separates observed syntax relationships from inferred cross-file symbol relationships.
    """
    t0 = time.monotonic()
    root = Path(root_dir).resolve()
    if not root.is_dir():
        raise FileNotFoundError(f"Owned source directory not found: {root}")

    discovered = 0
    scanned_files: list[dict[str, Any]] = []
    unsupported_files: list[str] = []
    lang_counts: dict[str, int] = defaultdict(int)
    backend_counts: dict[str, int] = defaultdict(int)

    all_symbols: list[dict[str, Any]] = []
    all_routes: list[dict[str, Any]] = []
    all_docs: list[dict[str, Any]] = []
    openapi_specs: list[dict[str, Any]] = []
    observed_relationships: list[dict[str, Any]] = []
    inferred_relationships: list[dict[str, Any]] = []
    syntax_errors: list[dict[str, Any]] = []

    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _SKIP_DIRS and not d.startswith("."))
        for fn in sorted(filenames):
            fp = Path(dirpath) / fn
            if fp.is_symlink():
                continue
            rel = str(fp.relative_to(root))
            ext = fp.suffix.lower()
            lang = EXT_TO_LANG.get(ext)
            if not lang:
                if len(unsupported_files) < 100:
                    unsupported_files.append(rel)
                continue
            discovered += 1
            if len(scanned_files) >= max_files:
                continue
            try:
                if fp.stat().st_size > max_file_bytes:
                    continue
                text = fp.read_text(encoding="utf-8", errors="replace")
            except Exception:
                continue

            fres = _analyze_file_treesitter(rel, lang, text)
            scanned_files.append({
                "file": rel,
                "language": lang,
                "parser_backend": fres["parser_backend"],
                "line_count": fres["line_count"],
                "ast_node_count": fres["ast_node_count"],
                "symbols_count": len(fres["symbols"]),
                "imports_count": len(fres["imports"]),
                "routes_count": len(fres["routes"]),
                "syntax_errors_count": len(fres["syntax_errors"]),
            })
            lang_counts[lang] += 1
            backend_counts[fres["parser_backend"]] += 1
            all_symbols.extend(fres["symbols"])
            all_routes.extend(fres["routes"])
            all_docs.extend(fres["docs"])
            observed_relationships.extend(fres["observed_relationships"])
            syntax_errors.extend(fres["syntax_errors"])
            if fres["openapi"]:
                openapi_specs.append(fres["openapi"])

    # Build module-to-file index for observed resolution & inferred symbol linkage
    stem_to_files: dict[str, list[str]] = defaultdict(list)
    symbol_index: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for sf in scanned_files:
        rel = sf["file"]
        stem = Path(rel).stem
        stem_to_files[stem].append(rel)
        mod_dotted = rel.rsplit(".", 1)[0].replace("/", ".")
        stem_to_files[mod_dotted].append(rel)
    for sym in all_symbols:
        if sym["kind"] in ("function", "class", "interface", "method", "type", "sql_table", "sql_view"):
            symbol_index[sym["name"]].append(sym)

    # Resolve module graph for cycle detection
    adj: dict[str, set[str]] = defaultdict(set)
    for edge in observed_relationships:
        src = edge["source"]
        tgt = edge["target"]
        tgt_tail = tgt.split(".")[-1].split("/")[-1].replace(".h", "").replace(".hpp", "")
        resolved = stem_to_files.get(tgt) or stem_to_files.get(tgt_tail) or []
        for rf in resolved:
            if rf != src:
                adj[src].add(rf)

    # Inferred relationships: OpenAPI operationId -> matching code function/method symbol
    for spec in openapi_specs:
        for ep in spec["endpoints"]:
            op_id = ep.get("operation_id") or ""
            if op_id and op_id in symbol_index:
                for sym in symbol_index[op_id]:
                    if sym["file"] != ep["file"]:
                        inferred_relationships.append({
                            "source": f"{ep['file']}:{ep['method']} {ep['path']}",
                            "source_file": ep["file"],
                            "source_line": ep["line"],
                            "target": f"{sym['file']}:{sym['name']}",
                            "target_file": sym["file"],
                            "target_line": sym["start_line"],
                            "kind": "openapi_operation_to_handler",
                            "provenance": "inferred",
                            "confidence": 0.85,
                            "rationale": f"Exact operationId '{op_id}' matches {sym['language']} {sym['kind']} symbol.",
                        })

    # Inferred relationships: duplicate/cross-language shared entity names (e.g., SQL table <-> class/struct/schema)
    sql_tables = {s["name"].lower(): s for s in all_symbols if s["kind"] == "sql_table"}
    for sym in all_symbols:
        if sym["kind"] in ("class", "struct", "interface", "type"):
            nm = sym["name"].lower()
            if nm in sql_tables or (nm + "s") in sql_tables:
                tbl = sql_tables.get(nm) or sql_tables.get(nm + "s")
                if tbl and tbl["file"] != sym["file"]:
                    inferred_relationships.append({
                        "source": f"{sym['file']}:{sym['name']}",
                        "source_file": sym["file"],
                        "source_line": sym["start_line"],
                        "target": f"{tbl['file']}:{tbl['name']}",
                        "target_file": tbl["file"],
                        "target_line": tbl["start_line"],
                        "kind": "model_to_sql_table_name_match",
                        "provenance": "inferred",
                        "confidence": 0.72,
                        "rationale": f"Type '{sym['name']}' name aligns with SQL table '{tbl['name']}'.",
                    })

    cycles = _find_cycles(adj)
    arch_nodes = [{"id": sf["file"], "language": sf["language"], "symbols": sf["symbols_count"]} for sf in scanned_files]
    arch_edges = [
        {"source": u, "target": v, "provenance": "observed"}
        for u, vs in sorted(adj.items())
        for v in sorted(vs)
    ] + [
        {"source": e["source_file"], "target": e["target_file"], "kind": e["kind"], "provenance": "inferred", "confidence": e["confidence"]}
        for e in inferred_relationships
    ]

    elapsed_ms = round((time.monotonic() - t0) * 1000.0, 2)
    return {
        "schema_version": "8.2-semantic-understanding",
        "read_only_guarantee": True,
        "execution_permitted": False,
        "attack_path_generation_enabled": False,
        "structural_observations_are_not_confirmed_vulnerabilities": True,
        "root_name": root.name,
        "latency_ms": elapsed_ms,
        "files_discovered": discovered,
        "files_scanned": len(scanned_files),
        "files_truncated": discovered > len(scanned_files),
        "languages_detected": dict(sorted(lang_counts.items())),
        "supported_languages_catalog": sorted(SUPPORTED_LANGUAGES.keys()) + ["openapi"],
        "parser_backends_used": dict(sorted(backend_counts.items())),
        "summary": {
            "symbols_count": len(all_symbols),
            "routes_count": len(all_routes),
            "openapi_specs_count": len(openapi_specs),
            "docs_extracted_count": len(all_docs),
            "observed_relationships_count": len(observed_relationships),
            "inferred_relationships_count": len(inferred_relationships),
            "circular_dependencies_count": len(cycles),
            "syntax_errors_count": len(syntax_errors),
            "unsupported_files_count": len(unsupported_files),
        },
        "files": scanned_files,
        "symbols": all_symbols[:500],
        "routes": all_routes[:250],
        "openapi_specs": openapi_specs,
        "docs_sample": all_docs[:100],
        "observed_relationships": observed_relationships[:400],
        "inferred_relationships": inferred_relationships[:200],
        "circular_dependencies": cycles,
        "syntax_errors": syntax_errors[:100],
        "unsupported_files": unsupported_files[:100],
        "architecture_graph": {
            "nodes_count": len(arch_nodes),
            "edges_count": len(arch_edges),
            "nodes": arch_nodes[:250],
            "edges": arch_edges[:400],
        },
    }
