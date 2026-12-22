#!/usr/bin/env bash
# ==============================================================================
# STRIX CTF v1.0.0 — 16-Check Portable Health Doctor (`verify_install.sh`)
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export STRIX_CTF_HOME="${STRIX_CTF_HOME:-$SCRIPT_DIR}"
export STRIX_HOME="$STRIX_CTF_HOME"
VENV_PY="$STRIX_CTF_HOME/.venv/bin/python"
[[ -x "$VENV_PY" ]] || VENV_PY="python3"

ROUTER_PORT="${STRIX_CTF_ROUTER_PORT:-${STRIX_ROUTER_PORT:-9192}}"
DASH_PORT="${STRIX_CTF_DASHBOARD_PORT:-${STRIX_DASHBOARD_PORT:-9195}}"
BRAIN_PORT="${STRIX_CTF_BRAIN_PORT:-${STRIX_BRAIN_PORT:-9196}}"

PASS=0
FAIL=0

check() {
  local label="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    echo "  [PASS] $label"
    PASS=$((PASS + 1))
  else
    echo "  [FAIL] $label"
    FAIL=$((FAIL + 1))
  fi
}

echo "================================================================"
echo "  STRIX CTF v1.0.0 — 16-Check Health Doctor"
echo "  STRIX_CTF_HOME: $STRIX_CTF_HOME"
echo "  Target Ports:   Router :$ROUTER_PORT | Dashboard :$DASH_PORT | Brain :$BRAIN_PORT"
echo "================================================================"

check "1. Python & virtualenv runtime packages" \
  "$VENV_PY" -c "import fastapi, uvicorn, pydantic, PIL, yaml, markdown, openpyxl"

check "2. Main CLI (strix_app.py --version & status --json on 9192/9195/9196)" \
  "$VENV_PY" -c "import json, subprocess, sys
ver = subprocess.check_output([sys.executable, '$STRIX_CTF_HOME/strix_app.py', '--version'], text=True)
assert 'STRIX CTF' in ver and '1.0.0' in ver, ver
st = json.loads(subprocess.check_output([sys.executable, '$STRIX_CTF_HOME/strix_app.py', 'status', '--json'], text=True))
assert st['app_name'] == 'STRIX CTF' and st['version'] == '1.0.0'
assert st['specialists_registered'] >= 300
assert st['ports']['router'] == int('$ROUTER_PORT')"

check "3. Knowledge Base SQLite read-only (strix_kb.db >= 5,000 docs, mode=ro)" \
  "$VENV_PY" -c "import sqlite3
c = sqlite3.connect('file:$STRIX_CTF_HOME/knowledge-base/strix_kb.db?mode=ro', uri=True)
n = c.execute('SELECT COUNT(*) FROM docs').fetchone()[0]
c.close()
assert n >= 5000, n"

check "4. Placeholder secrets skipped safely (strix_paths & strix_router)" \
  "$VENV_PY" -c "import os, sys
sys.path.insert(0, '$STRIX_CTF_HOME')
from strix_paths import is_placeholder_secret
assert is_placeholder_secret('YOUR_GROQ_API_KEY_HERE')
assert is_placeholder_secret('REPLACE_WITH_TOKEN')
os.environ['GROQ_API_KEY'] = 'YOUR_GROQ_API_KEY_HERE'
import strix_router as r
assert r.load_key('GROQ_API_KEY', cli_cfg_path='/nonexistent', launcher_path='/nonexistent', rc_paths=()) == ''"

check "5. Specialist Registry (>= 300 specialists, 13 divisions, >= 30 dedicated verifiers)" \
  "$VENV_PY" -c "import sys
sys.path.insert(0, '$STRIX_CTF_HOME')
from intelligence.specialist_registry_236 import build_default_registry
reg = build_default_registry()
s = reg.stats()
assert s['total_specialists'] >= 300, s
assert s['division_count'] >= 13 and s['verifier_count'] >= 30, s
assert s['dedicated_verifier_division_count'] >= 30, s"

check "6. Skills (>= 2000), Methodologies (>= 1000), Playbooks (>= 50) & Patterns (>= 120)" \
  "$VENV_PY" -c "import sys
sys.path.insert(0, '$STRIX_CTF_HOME')
from intelligence.skills_catalog import catalog_stats
from intelligence.methodology_engine import engine_stats
from intelligence.classification_engine import CLASSIFICATION_PATTERNS
cs = catalog_stats(); ms = engine_stats()
assert cs['total_skills'] >= 2000, cs
assert ms['total_methodologies'] >= 1000, ms
assert ms['total_playbooks'] >= 50, ms
assert len(CLASSIFICATION_PATTERNS) >= 120, len(CLASSIFICATION_PATTERNS)"

check "7. Tool Intelligence (>= 300 tools, 5 packs, 13+6 parsers) & 0 .strix paths" \
  "$VENV_PY" -c "import sys
sys.path.insert(0, '$STRIX_CTF_HOME')
from intelligence import tool_intelligence as ti
ts = ti.tool_stats()
assert ts['total_tools'] >= 300, ts
assert len(ti.TOOL_PACKS) == 5 and len(ti.SUPPORTED_PARSERS) >= 13
assert len(getattr(ti, 'EXTENDED_PARSERS', ())) >= 6
probe = ti.discover_safe_host_tools()
for name, entry in probe.items():
    if isinstance(entry, dict) and entry.get('installed'):
        p = str(entry.get('path') or '')
        assert '/.strix' not in p and 'strix-portable' not in p, (name, p)"

check "8. LLM Provider Registry (14 adapters, 5 operating profiles)" \
  "$VENV_PY" -c "import sys
sys.path.insert(0, '$STRIX_CTF_HOME')
from intelligence.llm_providers import ProviderRegistry
from intelligence.contracts import OperatingProfile
assert len(ProviderRegistry(env={}).list_providers()) == 14
assert len(list(OperatingProfile)) == 5"

check "9. Independent Verification Authority (>= 100 strategies + anti-self-approval)" \
  "$VENV_PY" -c "import sys
sys.path.insert(0, '$STRIX_CTF_HOME')
from intelligence.verification_authority import IndependentVerificationAuthority
iva = IndependentVerificationAuthority()
assert len(iva.list_strategies()) >= 100
asm = iva.assess_candidate('CTF{anti_self_check}', challenge_id='CHK-1', proposer_specialist_id='CRY-001', verifier_specialist_id='CRY-001')
assert asm.verdict.value == 'INVALID' and 'anti_self_approval' in asm.checks_failed"

check "10. Persistent Memory SQLite WAL integrity (>= 10 tables)" \
  "$VENV_PY" -c "import sys, tempfile
from pathlib import Path
sys.path.insert(0, '$STRIX_CTF_HOME')
from intelligence.persistent_memory import CTFIntelligenceMemoryDB
with tempfile.TemporaryDirectory() as td:
    db = CTFIntelligenceMemoryDB(Path(td) / 'mem.db')
    ic = db.integrity_check()
    tables = db.list_tables()
    db.close()
    assert ic['ok'] and ic['wal_mode'] == 'wal' and len(tables) >= 10, (ic, len(tables))"

check "11. Inline offline CTF Workspace (isolated temp home, 10-step TODO DAG, enriched fields)" \
  bash -c 'tmp=$(mktemp -d); trap "rm -rf $tmp" EXIT
mkdir -p "$tmp/knowledge-base"
ln -s "$2/knowledge-base/strix_kb.db" "$tmp/knowledge-base/strix_kb.db"
if [[ -f "$2/knowledge-base/strix_ctf_expanded_kb.db" ]]; then ln -s "$2/knowledge-base/strix_ctf_expanded_kb.db" "$tmp/knowledge-base/strix_ctf_expanded_kb.db"; fi
STRIX_CTF_HOME="$tmp" STRIX_HOME="$tmp" "$1" "$2/strix_app.py" ctf \
  --title "Doctor Inline Check" --inline "Q1RGe3N0cml4X2N0Zl92MTAwX29rfQ==" \
  --operating-profile FAST --json | "$1" -c "import json, sys
ws = json.load(sys.stdin)
assert ws[\"offline_challenge\"] and len(ws[\"todo_list\"]) >= 6
assert ws[\"operating_profile\"] == \"FAST\"
assert len((ws.get(\"specialist_team\") or {}).get(\"members\") or []) >= 5
assert \"model_decision\" in ws and \"verification_assessments\" in ws
assert any(\"CTF{strix_ctf_v100_ok}\" in f[\"value\"] for f in ws[\"candidate_flags\"])"' _ "$VENV_PY" "$STRIX_CTF_HOME"

check "12. Offline 6-Challenge CTF Practice Pack solves 6/6 VERIFIED through Workspaces" \
  bash -c 'tmp=$(mktemp -d); trap "rm -rf $tmp" EXIT
mkdir -p "$tmp/knowledge-base"
ln -s "$2/knowledge-base/strix_kb.db" "$tmp/knowledge-base/strix_kb.db"
if [[ -f "$2/knowledge-base/strix_ctf_expanded_kb.db" ]]; then ln -s "$2/knowledge-base/strix_ctf_expanded_kb.db" "$tmp/knowledge-base/strix_ctf_expanded_kb.db"; fi
STRIX_CTF_HOME="$tmp" STRIX_HOME="$tmp" "$1" "$2/strix_app.py" practice --dir "$tmp/prac" --json | "$1" -c "import json, sys
res = json.load(sys.stdin)
assert res[\"verified\"] == 6 and res[\"total\"] == 6, res"' _ "$VENV_PY" "$STRIX_CTF_HOME"

check "13. Visual Brain CTF Graph builder reflects real workspaces & TODO DAG" \
  bash -c 'tmp=$(mktemp -d); trap "rm -rf $tmp" EXIT
mkdir -p "$tmp/knowledge-base"
ln -s "$2/knowledge-base/strix_kb.db" "$tmp/knowledge-base/strix_kb.db"
if [[ -f "$2/knowledge-base/strix_ctf_expanded_kb.db" ]]; then ln -s "$2/knowledge-base/strix_ctf_expanded_kb.db" "$tmp/knowledge-base/strix_ctf_expanded_kb.db"; fi
STRIX_CTF_HOME="$tmp" STRIX_HOME="$tmp" "$1" -c "import sys
sys.path.insert(0, \"$2\")
from ctf import CTFWorkspaceEngine
from pathlib import Path
CTFWorkspaceEngine(base_root=Path(\"$tmp\") / \"ctf_projects\").start_workspace(title=\"Graph Check\", inline_text=\"Q1RGe2dyYXBoX2NoZWNrfQ==\")
from nexus.ctf_brain_graph import build_ctf_full_graph
g = build_ctf_full_graph()
ids = [n[\"id\"] for n in g[\"nodes\"]]
assert any(i.startswith(\"ctf_ws:\") for i in ids) and any(i.startswith(\"ctf_todo:\") for i in ids)"' _ "$VENV_PY" "$STRIX_CTF_HOME"

check "14. MCP server interfaces import cleanly & expose >= 50 CTF tool definitions" \
  "$VENV_PY" -c "import sys
sys.path.insert(0, '$STRIX_CTF_HOME')
import mcp_ctf_server, mcp_kb_server, mcp_tool_intel_server
assert len(getattr(mcp_ctf_server, 'TOOLS', ())) >= 50"

check "16. Expanded Intelligence (TTPs/Techniques, Repos, Dual-DB KB, Graph, Reasoner, Evaluator)" \
  "$VENV_PY" -c "import sqlite3, sys
sys.path.insert(0, '$STRIX_CTF_HOME')
from intelligence.ttp_taxonomy import taxonomy_stats
from intelligence.github_repo_intelligence import repo_stats
from intelligence.unified_intelligence_graph import UnifiedIntelligenceGraph
from intelligence.llm_reasoner import LLMSpecialistReasoner, REASONING_CAPABILITIES
from intelligence.capability_evaluator import ContinuousCapabilityEvaluator, EVALUATOR_METRICS
tx = taxonomy_stats()
assert tx['total_ttps'] >= 1000 and tx['total_techniques'] >= 1000, tx
rs = repo_stats()
assert rs['total_repos'] >= 1000, rs
status_sum = int(rs['indexed_count']) + int(rs['installed_count']) + int(rs['integrated_count']) + int(rs['independently_tested_count'])
assert status_sum == int(rs['total_repos']), (status_sum, rs)
c1 = sqlite3.connect('file:$STRIX_CTF_HOME/knowledge-base/strix_kb.db?mode=ro', uri=True)
n1 = c1.execute('SELECT COUNT(*) FROM docs').fetchone()[0]
c1.close()
c2 = sqlite3.connect('file:$STRIX_CTF_HOME/knowledge-base/strix_ctf_expanded_kb.db?mode=ro', uri=True)
n2 = c2.execute('SELECT COUNT(*) FROM docs').fetchone()[0]
c2.close()
assert n2 >= 17000 and (n1 + n2) >= 25000, (n1, n2)
gs = UnifiedIntelligenceGraph().graph_stats()
assert gs['node_count'] >= 3000 and gs['kb_backed_docs'] >= 25000, gs
assert LLMSpecialistReasoner is not None and len(REASONING_CAPABILITIES) == 18
assert ContinuousCapabilityEvaluator is not None and len(EVALUATOR_METRICS) == 11"

# 15. Optional live HTTP checks on :9192 / :9195 / :9196 when services are running
if [[ "${VERIFY_LIVE_SERVICES:-0}" == "1" ]] || curl -s -o /dev/null --max-time 1 "http://127.0.0.1:$DASH_PORT/api/strix/system-status" 2>/dev/null; then
  check "15. Live HTTP services (:$ROUTER_PORT/health, :$DASH_PORT/api/strix/system-status, :$BRAIN_PORT/brain)" \
    bash -c '[[ "$(curl -s -o /dev/null -w "%{http_code}" --max-time 4 "http://127.0.0.1:'"$ROUTER_PORT"'/health")" == "200" ]] \
      && curl -fsS --max-time 4 "http://127.0.0.1:'"$DASH_PORT"'/api/strix/system-status" | grep -q "operating_mode" \
      && curl -fsS --max-time 4 "http://127.0.0.1:'"$DASH_PORT"'/api/ctf/workspaces" | grep -q "workspaces" \
      && [[ "$(curl -s -o /dev/null -w "%{http_code}" --max-time 4 "http://127.0.0.1:'"$BRAIN_PORT"'/brain")" == "200" ]] \
      && curl -fsS --max-time 4 "http://127.0.0.1:'"$BRAIN_PORT"'/api/brain/graph?mode=ctf" | grep -q "nodes"'
else
  echo "  [INFO] 15. Live web services not started yet (optional). Start anytime with: ./start_strix_ctf.sh"
fi

echo "================================================================"
echo "  RESULT: $PASS passed, $FAIL failed"
echo "================================================================"
[[ "$FAIL" -eq 0 ]]
