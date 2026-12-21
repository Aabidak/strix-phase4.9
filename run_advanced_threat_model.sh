#!/usr/bin/env bash
# Launch Strix with the Ultra-Advanced 9-Framework Threat Modeling Suite
# Usage:
#   ${STRIX_HOME:-$HOME/.strix-phase49}/run_advanced_threat_model.sh -t https://target.example.com
#   ${STRIX_HOME:-$HOME/.strix-phase49}/run_advanced_threat_model.sh -t /path/to/local/repo [extra strix args...]

set -euo pipefail

SKILLS="threatmodel/apex_multi_framework_threat_model,threatmodel/adversarial_attack_chains_and_chokepoints,threatmodel/ai_agentic_cloud_zero_trust_threat_model,threatmodel/stride_and_dfd_threat_modeling,threatmodel/pasta_risk_centric_threat_modeling,threatmodel/attack_trees_and_kill_chain_modeling,threatmodel/api_saas_and_payment_threat_modeling,threatmodel/cloud_and_kubernetes_threat_modeling,threatmodel/linddun_privacy_and_ai_threat_modeling"
PROMPT_FILE="${STRIX_HOME:-$HOME/.strix-phase49}/prompts/advanced_threat_model_methodology.txt"

if [[ $# -eq 0 ]]; then
    echo "Usage: $0 -t <target-url-or-repo-path> [extra strix flags...]"
    exit 1
fi

exec ${STRIX_HOME:-$HOME/.strix-phase49}/bin/strix \
    -m deep \
    --skills "$SKILLS" \
    --instruction-file "$PROMPT_FILE" \
    "$@"
