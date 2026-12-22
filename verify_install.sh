#!/usr/bin/env bash
# ==============================================================================
# STRIX Hybrid CTF V1 (V1.0.0) [Strix_Hybrid-CTF_V1] — 16-Check Health Doctor
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export STRIX_CTF_HOME="${STRIX_CTF_HOME:-$SCRIPT_DIR}"
export STRIX_HOME="$STRIX_CTF_HOME"
VENV_PY="$STRIX_CTF_HOME/.venv/bin/python"
[[ -x "$VENV_PY" ]] || VENV_PY="python3"

# Port resolution: explicit env override -> logs/active_ports.env -> V1 defaults
_EXPLICIT_ROUTER_PORT="${STRIX_CTF_ROUTER_PORT:-${STRIX_ROUTER_PORT:-}}"
_EXPLICIT_DASH_PORT="${STRIX_CTF_DASHBOARD_PORT:-${STRIX_DASHBOARD_PORT:-}}"
_EXPLICIT_BRAIN_PORT="${STRIX_CTF_BRAIN_PORT:-${STRIX_BRAIN_PORT:-}}"
ROUTER_PORT=""
DASH_PORT=""
BRAIN_PORT=""
if [[ -f "$STRIX_CTF_HOME/logs/active_ports.env" ]]; then
  while IFS='=' read -r _ak _av; do
    [[ -z "$_ak" || "$_ak" == \#* ]] && continue
    _av="${_av%\"}"
    _av="${_av#\"}"
    case "$_ak" in
      STRIX_CTF_ROUTER_PORT) ROUTER_PORT="$_av" ;;
      STRIX_CTF_DASHBOARD_PORT) DASH_PORT="$_av" ;;
      STRIX_CTF_BRAIN_PORT) BRAIN_PORT="$_av" ;;
    esac
  done < "$STRIX_CTF_HOME/logs/active_ports.env"
fi
ROUTER_PORT="${_EXPLICIT_ROUTER_PORT:-${ROUTER_PORT:-9192}}"
DASH_PORT="${_EXPLICIT_DASH_PORT:-${DASH_PORT:-9195}}"
BRAIN_PORT="${_EXPLICIT_BRAIN_PORT:-${BRAIN_PORT:-9196}}"

EXPECTED_REAL_SHA="4d1c8f24e191098c3c575fea34cea663cae3b6c557823927161e89cd0ef483e8"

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
echo "  STRIX Hybrid CTF V1 (V1.0.0) [Strix_Hybrid-CTF_V1] — 16-Check Health Doctor"
echo "  STRIX_CTF_HOME: $STRIX_CTF_HOME"
echo "  Target Ports:   Router :$ROUTER_PORT | Dashboard :$DASH_PORT | Brain :$BRAIN_PORT"
echo "================================================================"

# Non-failing API key status check (ignores untouched YOUR_*_HERE placeholders; never prints raw keys)
_KEY_CONFIGURED=""
for _kf in "$STRIX_CTF_HOME/router_keys.env" "$STRIX_CTF_HOME/config/api_keys.env"; do
  if [[ -f "$_kf" ]] && grep -E "^[A-Z0-9_]+=.+" "$_kf" | grep -vE "^(OLLAMA_BASE_URL|G4F_API_BASE)=" | grep -vqE "=(YOUR_|.*_HERE$|PLACEHOLDER$|CHANGEME$|0$)"; then
    _KEY_CONFIGURED="$_kf"
    break
  fi
done
if [[ -n "$_KEY_CONFIGURED" ]]; then
  echo "  [PASS] API key file configured ($_KEY_CONFIGURED)"
else
  echo "  [WARN] No real API keys configured yet -> copy api_keys.env.example to api_keys.env, add 1+ key, and run ./setup_keys.sh (offline mode still works)"
fi

check "1. Python & virtualenv runtime packages" \
  "$VENV_PY" -c "import fastapi, uvicorn, pydantic, PIL, yaml, markdown, openpyxl"

check "2. V1 identity, CLI launchers, HUD meter URL & bin/strix.real SHA-256" \
  "$VENV_PY" -c "import hashlib, json, os, subprocess, sys, tempfile
from pathlib import Path
home = Path('$STRIX_CTF_HOME')
sys.path.insert(0, str(home))
import strix_paths
assert strix_paths.APP_NAME == 'STRIX Hybrid CTF V1', strix_paths.APP_NAME
assert strix_paths.TECHNICAL_ID == 'Strix_Hybrid-CTF_V1', strix_paths.TECHNICAL_ID
assert strix_paths.APP_VERSION == 'V1.0.0', strix_paths.APP_VERSION
assert strix_paths.DEFAULT_ROUTER_PORT == 9192
assert strix_paths.DEFAULT_DASHBOARD_PORT == 9195
assert strix_paths.DEFAULT_BRAIN_PORT == 9196
os.environ.pop('STRIX_ROUTER_URL', None)
import importlib, strix_hud_bar, token_monitor
importlib.reload(strix_hud_bar)
importlib.reload(token_monitor)
hud_u = strix_hud_bar.resolve_router_tokens_url()
tok_u = token_monitor.DEFAULT_URL
assert ':$ROUTER_PORT/tokens' in hud_u and ':9092' not in hud_u, hud_u
assert ':$ROUTER_PORT' in tok_u and ':9092' not in tok_u, tok_u
with tempfile.TemporaryDirectory() as td:
    rj = Path(td) / 'synth_run' / 'run.json'
    rj.parent.mkdir(parents=True)
    rj.write_text(json.dumps({'run_name': 'synth_run', 'llm_usage': {'input_tokens': 12000, 'output_tokens': 345, 'total_tokens': 12345, 'requests': 2}}), encoding='utf-8')
    ru = strix_hud_bar.read_run_usage(str(rj))
    rendered = '\n'.join(strix_hud_bar.render_hud({'ready_models': 10, 'total_models': 10, 'session': {}, 'live': {'in_flight': []}, 'recent': []}, ru, 120))
    assert 'STRIX AI METER' in rendered and 'EXACT' in rendered and '12.3K' in rendered, rendered
out_sctf = subprocess.check_output(['bash', str(home / 'bin' / 'sctf'), '--help'], text=True)
assert 'STRIX Hybrid CTF V1' in out_sctf and 'sctf practice' in out_sctf
out_strix = subprocess.check_output(['bash', str(home / 'bin' / 'strix'), '--help'], text=True)
assert 'usage:' in out_strix.lower()
real_bin = home / 'bin' / 'strix.real'
if real_bin.is_file():
    h = hashlib.sha256()
    with real_bin.open('rb') as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b''):
            h.update(chunk)
    assert h.hexdigest() == '$EXPECTED_REAL_SHA', h.hexdigest()"

check "3. Knowledge Base SQLite read-only (strix_kb.db >= 5,000 docs, mode=ro)" \
  "$VENV_PY" -c "import sqlite3
c = sqlite3.connect('file:$STRIX_CTF_HOME/knowledge-base/strix_kb.db?mode=ro', uri=True)
n = c.execute('SELECT COUNT(*) FROM docs').fetchone()[0]
c.close()
assert n >= 5000, n"

check "4. Placeholder secrets skipped safely (isolated temp home)" \
  "$VENV_PY" -c "import os, subprocess, sys, tempfile
from pathlib import Path
with tempfile.TemporaryDirectory() as td:
    cfg = Path(td) / 'config'
    cfg.mkdir(parents=True, exist_ok=True)
    (cfg / 'api_keys.env').write_text('GROQ_API_KEY=YOUR_GROQ_API_KEY_HERE\n', encoding='utf-8')
    env = os.environ.copy()
    env['STRIX_CTF_HOME'] = td
    env['STRIX_HOME'] = td
    env['GROQ_API_KEY'] = 'YOUR_GROQ_API_KEY_HERE'
    code = (
        'import sys; sys.path.insert(0, sys.argv[1]); '
        'from strix_paths import is_placeholder_secret; '
        'assert is_placeholder_secret(\"YOUR_GROQ_API_KEY_HERE\"); '
        'assert is_placeholder_secret(\"REPLACE_WITH_TOKEN\"); '
        'import strix_router as r; '
        'assert r.load_key(\"GROQ_API_KEY\", cli_cfg_path=\"/nonexistent\", launcher_path=\"/nonexistent\", rc_paths=()) == \"\"'
    )
    subprocess.check_call([sys.executable, '-c', code, '$STRIX_CTF_HOME'], env=env)"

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

check "11. Inline offline CTF Workspace & Desktop Docs (Strix_Hybrid-CTF_V1)" \
  bash -c 'tmp=$(mktemp -d); trap "rm -rf $tmp" EXIT
mkdir -p "$tmp/knowledge-base" "$tmp/Desktop"
ln -s "$2/knowledge-base/strix_kb.db" "$tmp/knowledge-base/strix_kb.db"
if [[ -f "$2/knowledge-base/strix_ctf_expanded_kb.db" ]]; then ln -s "$2/knowledge-base/strix_ctf_expanded_kb.db" "$tmp/knowledge-base/strix_ctf_expanded_kb.db"; fi
STRIX_CTF_HOME="$tmp" STRIX_HOME="$tmp" "$1" -c "
import sys
from pathlib import Path
sys.path.insert(0, \"$2\")
from ctf import CTFWorkspaceEngine
from ctf.session_documentation import CTFSessionDocumentationManager
ws = CTFWorkspaceEngine(base_root=Path(\"$tmp\") / \"ctf_projects\").start_workspace(
    title=\"Doctor Inline Check\",
    inline_text=\"Q1RGe3N0cml4X2N0Zl92MTAwX29rfQ==\",
    operating_profile=\"FAST\",
    ai_assist=False,
)
assert ws[\"offline_challenge\"] and len(ws[\"todo_list\"]) >= 6
assert ws[\"operating_profile\"] == \"FAST\"
assert len((ws.get(\"specialist_team\") or {}).get(\"members\") or []) >= 5
assert \"model_decision\" in ws and \"verification_assessments\" in ws
all_flags = (ws.get(\"candidate_flags\") or []) + (ws.get(\"confirmed_flags\") or [])
assert any(\"CTF{strix_ctf_v100_ok}\" in str(f.get(\"value\", \"\")) for f in all_flags), all_flags
mgr = CTFSessionDocumentationManager(desktop_dir=Path(\"$tmp\") / \"Desktop\")
sess = mgr.create_or_resume_session(\"Doctor_Check\")
assert (Path(\"$tmp\") / \"Desktop\" / \"Strix_Hybrid-CTF_V1\" / \"Doctor_Check\").is_dir(), sess
"' _ "$VENV_PY" "$STRIX_CTF_HOME"

check "12. Offline 6-Challenge CTF Practice Pack solves 6/6 VERIFIED through Workspaces" \
  bash -c 'tmp=$(mktemp -d); trap "rm -rf $tmp" EXIT
mkdir -p "$tmp/knowledge-base"
ln -s "$2/knowledge-base/strix_kb.db" "$tmp/knowledge-base/strix_kb.db"
if [[ -f "$2/knowledge-base/strix_ctf_expanded_kb.db" ]]; then ln -s "$2/knowledge-base/strix_ctf_expanded_kb.db" "$tmp/knowledge-base/strix_ctf_expanded_kb.db"; fi
STRIX_CTF_HOME="$tmp" STRIX_HOME="$tmp" "$1" -c "
import hashlib, sys
from pathlib import Path
sys.path.insert(0, \"$2\")
from ctf import CTFWorkspaceEngine, generate_practice_pack
pack = generate_practice_pack(Path(\"$tmp\") / \"prac\")
eng = CTFWorkspaceEngine(base_root=Path(\"$tmp\") / \"ws\")
verified = 0
for ch in pack[\"challenges\"]:
    ws = eng.start_workspace(
        title=ch[\"title\"],
        category_hint=ch[\"category\"],
        artifact_paths=[ch[\"artifact\"]],
        expected_flag_sha256=ch[\"expected_flag_sha256\"],
        operating_profile=\"FAST\",
        ai_assist=False,
    )
    conf = ws.get(\"confirmed_flags\") or []
    matched = any(
        hashlib.sha256(str(f.get(\"value\", \"\")).encode(\"utf-8\")).hexdigest() == ch[\"expected_flag_sha256\"]
        for f in conf
    )
    if ws.get(\"flag_status\") == \"VERIFIED\" and matched:
        verified += 1
assert verified == 6 and len(pack[\"challenges\"]) == 6, (verified, len(pack[\"challenges\"]))
"' _ "$VENV_PY" "$STRIX_CTF_HOME"

check "13. Visual Brain CTF Graph builder reflects real workspaces & TODO DAG" \
  bash -c 'tmp=$(mktemp -d); trap "rm -rf $tmp" EXIT
mkdir -p "$tmp/knowledge-base"
ln -s "$2/knowledge-base/strix_kb.db" "$tmp/knowledge-base/strix_kb.db"
if [[ -f "$2/knowledge-base/strix_ctf_expanded_kb.db" ]]; then ln -s "$2/knowledge-base/strix_ctf_expanded_kb.db" "$tmp/knowledge-base/strix_ctf_expanded_kb.db"; fi
STRIX_CTF_HOME="$tmp" STRIX_HOME="$tmp" "$1" -c "import sys
sys.path.insert(0, \"$2\")
from ctf import CTFWorkspaceEngine
from pathlib import Path
CTFWorkspaceEngine(base_root=Path(\"$tmp\") / \"ctf_projects\").start_workspace(title=\"Graph Check\", inline_text=\"Q1RGe2dyYXBoX2NoZWNrfQ==\", ai_assist=False)
from nexus.ctf_brain_graph import build_ctf_full_graph
g = build_ctf_full_graph()
ids = [n[\"id\"] for n in g[\"nodes\"]]
assert any(i.startswith(\"ctf_ws:\") for i in ids) and any(i.startswith(\"ctf_todo:\") for i in ids)"' _ "$VENV_PY" "$STRIX_CTF_HOME"

check "14. MCP server interfaces & canonical 5-server CTF config (0 .strix paths)" \
  "$VENV_PY" -c "import json, sys
from pathlib import Path
sys.path.insert(0, '$STRIX_CTF_HOME')
import mcp_ctf_server, mcp_kb_server, mcp_tool_intel_server
from strix_paths import ensure_canonical_mcp_config_files, PERMITTED_CTF_NODE_TOOLS
assert len(getattr(mcp_ctf_server, 'TOOLS', ())) >= 50
cfg_path = ensure_canonical_mcp_config_files(strix_home=Path('$STRIX_CTF_HOME'), ctf_enabled=True)
entries = json.loads(Path(cfg_path).read_text(encoding='utf-8'))
assert isinstance(entries, list) and len(entries) == 5, entries
names = {e['name'] for e in entries}
expected = {'strix-knowledge-base', 'strix-tool-intelligence', 'strix-live-intelligence', 'strix-ctf-intelligence-node', 'strix-ctf-top100'}
assert names == expected, (names, expected)
raw = json.dumps(entries)
assert '/.strix' not in raw and 'strix-portable' not in raw, raw
by_name = {e['name']: e for e in entries}
assert len(by_name['strix-ctf-intelligence-node']['allowed_tools']) == len(PERMITTED_CTF_NODE_TOOLS)"

# 15. Optional live HTTP checks on :$ROUTER_PORT / :$DASH_PORT / :$BRAIN_PORT when services are running
if [[ "${VERIFY_LIVE_SERVICES:-0}" == "1" ]] || [[ "$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:$DASH_PORT/health" 2>/dev/null || echo 000)" == "200" ]]; then
  check "15. Live HTTP services (:$ROUTER_PORT, :$DASH_PORT, :$BRAIN_PORT, UI/Designer/v8 & 401 fail-closed)" \
    bash -c '[[ "$(curl -s -o /dev/null -w "%{http_code}" --max-time 4 "http://127.0.0.1:'"$ROUTER_PORT"'/health")" == "200" ]] \
      && [[ "$(curl -s -o /dev/null -w "%{http_code}" --max-time 4 "http://127.0.0.1:'"$DASH_PORT"'/")" == "200" ]] \
      && [[ "$(curl -s -o /dev/null -w "%{http_code}" --max-time 4 "http://127.0.0.1:'"$DASH_PORT"'/health")" == "200" ]] \
      && [[ "$(curl -s -o /dev/null -w "%{http_code}" --max-time 4 "http://127.0.0.1:'"$DASH_PORT"'/api/observability/health")" == "200" ]] \
      && [[ "$(curl -s -o /dev/null -w "%{http_code}" --max-time 4 "http://127.0.0.1:'"$DASH_PORT"'/api/docs/designer/templates?thumbnails=false")" == "200" ]] \
      && [[ "$(curl -s -o /dev/null -w "%{http_code}" --max-time 4 "http://127.0.0.1:'"$DASH_PORT"'/api/v8/intelligence/overview")" == "200" ]] \
      && curl -fsS --max-time 4 "http://127.0.0.1:'"$DASH_PORT"'/api/ctf/overview" | "$1" -c "import json, sys; d=json.load(sys.stdin); assert d.get(\"version\")==\"V1.0.0\" and d.get(\"technical_id\")==\"Strix_Hybrid-CTF_V1\", d" \
      && [[ "$(curl -s -o /dev/null -w "%{http_code}" --max-time 4 "http://127.0.0.1:'"$DASH_PORT"'/api/admin/ctf/private-evidence?reveal=1")" == "401" ]] \
      && [[ "$(curl -s -o /dev/null -w "%{http_code}" --max-time 4 "http://127.0.0.1:'"$BRAIN_PORT"'/brain")" == "200" ]] \
      && [[ "$(curl -s -o /dev/null -w "%{http_code}" --max-time 4 "http://127.0.0.1:'"$BRAIN_PORT"'/visual-brain/brain.js")" == "200" ]] \
      && [[ "$(curl -s -o /dev/null -w "%{http_code}" --max-time 4 "http://127.0.0.1:'"$BRAIN_PORT"'/api/brain/ctf")" == "200" ]]' _ "$VENV_PY"
else
  echo "  [INFO] 15. Live web services not started yet (optional). Start anytime with: ~/strix-ctf/start_strix.sh"
fi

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

echo "================================================================"
echo "  RESULT: $PASS passed, $FAIL failed"
echo "================================================================"
[[ "$FAIL" -eq 0 ]]
