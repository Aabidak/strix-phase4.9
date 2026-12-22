---
name: attack_trees_and_kill_chain_modeling
description: Goal-oriented Attack Trees (AND/OR decomposition) and Defense Trees to model multi-step compromise paths and identify minimum-cost architectural choke points
---

# Attack Trees & Defense-Tree Modeling

Decompose high-impact adversary goals into structured AND/OR trees to reveal the easiest paths to compromise and the highest-leverage defensive choke points.

## 1. Building Structured Attack Trees
- **Root Goal**: State a concrete crown-jewel objective (e.g., *"Access another tenant's student roster"*, *"Activate paid plan without payment"*, *"Take over an admin account"*).
- **OR Nodes (Alternative Paths)**: Distinct ways to achieve the goal (e.g., BOLA on `/api/roster/{id}` OR forged admin JWT OR leaked export URL OR cross-tenant cache bleed).
- **AND Nodes (Required Preconditions)**: Multiple conditions all needed along a single branch (e.g., predictable object ID **AND** missing server-side tenant check).
- Annotate each leaf with **Precondition (Auth/Role)**, **Feasibility (Low/Med/High)**, **Detectability**, and **Existing Control Status (Verified / Missing / Unknown)**.

## 2. Converting Attack Trees into Defense Trees
- Identify **cut sets** — defensive controls that block an entire branch or multiple branches simultaneously:
  - Enforcing server-side tenant RLS eliminates every BOLA leaf at once.
  - Enforcing signed server-verified webhooks + catalog pricing eliminates every client-side checkout tampering leaf.
  - Enforcing phishing-resistant MFA + short-lived rotated sessions cuts credential-based takeover branches.
- Prioritize fixes that close **lowest-effort / highest-impact** branches first.
