---
name: advanced_ai_llm_app_security_audit
description: Defensive security audit for AI/LLM applications, RAG pipelines, MCP servers, and tool-using agents mapped to OWASP LLM Top 10 (2025/2026)
---

# Advanced AI / LLM & Agentic Application Security Audit

Audit LLM-powered applications, RAG pipelines, MCP servers, and autonomous tool-calling agents for architectural trust-boundary gaps (OWASP Top 10 for LLM Applications LLM01–LLM10).

## 1. Prompt & Data Trust Boundaries (LLM01 / LLM06)
- Inspect how untrusted external content (web pages, emails, PDFs, database rows, ticket comments, tool outputs, retrieved RAG chunks) enters the model prompt.
- Verify clear structural separation between trusted system instructions and untrusted user/retrieved data, and ensure sensitive system secrets/API keys are never placed inside system prompts (LLM07).

## 2. Tool-Use & Agentic Least Privilege (LLM06 Excessive Agency)
- **Strict Tool Scoping**: Audit every function/tool exposed to an LLM or MCP server. Destructive, external-network, file-write, SQL, or payment actions must enforce least-privilege schemas, static allowlists, and server-side authorization checks independent of the LLM.
- **Human-in-the-Loop Gates**: Require explicit user confirmation for high-impact state changes (deleting data, modifying permissions, sending external messages, executing financial actions).
- **Argument Validation**: Treat all LLM-generated tool arguments as untrusted input — validate against strict schemas (parameterized SQL, canonicalized paths within an allowed root, URL scheme/CIDR allowlists).

## 3. RAG, Vector Stores & Output Handling (LLM02 / LLM05 / LLM08)
- **Tenant & Document ACL Enforcement**: Verify vector database queries enforce per-user and per-tenant ACL metadata filters **before** retrieval — never rely on the LLM to filter out unauthorized retrieved chunks.
- **Safe Output Encoding (LLM05)**: Confirm LLM output rendered in HTML/Markdown/SQL/shell contexts is strictly sanitized/encoded (preventing XSS, SQLi, or command injection from model output).
- **Resource & Cost Controls (LLM10)**: Verify per-user rate limits, input/output token caps, max recursion/tool-loop limits, and request timeouts to prevent unbounded consumption or wallet-drain DoS.
