"""Regression tests for Visual Brain high-scale layout and dynamic CTF router label."""
from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

ROOT = Path(os.environ.get("STRIX_CTF_HOME") or Path(__file__).resolve().parents[1])


def test_brain_graph_uses_dynamic_ctf_router_port_label():
    from nexus.knowledge_brain_graph import build_knowledge_graph_view
    from strix_paths import get_port

    router_port = int(get_port("router") or 9192)
    g = build_knowledge_graph_view(mode="architecture")
    nodes = g.get("nodes") or []
    rnodes = [n for n in nodes if n.get("id") == "core:llm_router"]
    assert len(rnodes) == 1
    assert rnodes[0]["label"] == f"LLM Router (:{router_port})"
    assert rnodes[0]["meta"]["router_port"] == router_port
    assert not [n for n in nodes if "LLM Router (:9092)" in str(n.get("label") or "")]


def test_visual_brain_index_cache_bust_versions():
    html = (ROOT / "visual_brain" / "index.html").read_text(encoding="utf-8")
    assert '/visual-brain/brain.css?v=6.9.4' in html
    assert '/visual-brain/brain.js?v=6.9.5' in html


def test_visual_brain_js_syntax_and_high_scale_guards():
    brain_js = ROOT / "visual_brain" / "brain.js"
    src = brain_js.read_text(encoding="utf-8")
    for token in (
        "maxRowsPerSub",
        "subColGapX",
        "edgeDensityScale",
        "state.visibleNodes.length > 3200",
        "staggerPx",
        "meta.prismCols",
    ):
        assert token in src, f"Missing high-scale guard token: {token}"
    node_bin = shutil.which("node")
    if node_bin:
        res = subprocess.run([node_bin, "--check", str(brain_js)], capture_output=True, text=True, check=False)
        assert res.returncode == 0, res.stderr
