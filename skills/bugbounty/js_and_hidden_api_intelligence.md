---
name: js_and_hidden_api_intelligence
description: Dedicated JavaScript and hidden API intelligence agent methodology combining getJS, jsluice, xnLinkFinder, sourcemapper, arjun, strix-bb-js-intel, and GAP/Caido workflows with strict credential redaction and non-use safety controls
---

# JavaScript & Hidden API Intelligence Agent Methodology

Extract complete client-side attack surface intelligence from authorized web applications, SPAs, bundles, and sourcemaps while enforcing strict credential-handling ethics.

## 1. Tool Ecosystem & Safe Orchestration
Use the integrated STRIX sandbox toolchain in sequence (respecting program scope and rate limits):
1. **JS Asset Collection (`getJS`, `katana`)**: Harvest all first-party JavaScript bundles, dynamic Webpack/Vite chunks, service workers, and manifest files across in-scope hosts.
2. **AST & Deep Link Extraction (`jsluice`, `xnLinkFinder`, `strix-bb-js-intel`)**:
   - Run `jsluice urls` and `jsluice secrets` (AST-based parsing) to capture dynamic `fetch`/`axios`/GraphQL URLs, query parameters, and request body schemas missed by plain regexes.
   - Run `xnLinkFinder` (the actively maintained successor to `LinkFinder`) across downloaded JS directories and Caido/HAR exports to uncover hidden routes and build target-specific parameter wordlists (mirroring the GAP Burp Extension workflow).
   - Run `strix-bb-js-intel <js_dir> --program <slug>` to produce a structured JSON catalog partitioned into `in_scope_absolute_urls`, `out_of_scope_absolute_urls`, `relative_routes`, `api_routes`, `parameters`, `sourcemap_refs`, `auth_touchpoints`, and **SHA-256 redacted** `secret_indicators`.
3. **Sourcemap Reconstruction (`sourcemapper`, `strix-js-intel`)**:
   - Check every bundle for `//# sourceMappingURL=` references and `.js.map` files.
   - When an authorized production sourcemap is publicly exposed, unpack the original source tree into `/workspace/sourcemap-src/` using `sourcemapper` or `strix-js-intel` to inspect exact API DTO definitions, admin routes, role guards, and feature flags.
4. **Hidden Parameter Discovery (`arjun`, Caido `ParamFinder` / `Param Miner` methodology)**:
   - Use `arjun` (with conservative rate-limiting) and Caido parameter analysis on high-value API endpoints to identify undocumented query/JSON/header parameters (`debug`, `role`, `tenant_id`, `org_id`, `isAdmin`, `include`, `fields`).
   - *Tool Safety Note:* `Kiterunner` is intentionally excluded from automated runs where rate limits apply due to high request volume; use targeted `ffuf` + `strix-api-audit` + `arjun` against routes mined from JS bundles instead.

## 2. Six Mandatory Intelligence Outputs
Every JS/API intelligence pass MUST document:
1. **Discovered Endpoints & Hidden API Routes** (REST `/api/*`, `/v1/*`, `/v2/*`, GraphQL operations, WebSocket/SSE channels, admin/internal/partner routes).
2. **Extracted Parameter Names & DTO Fields** (especially authorization, tenant-binding, pricing, role, and URL-accepting fields).
3. **Source-Map Exposure Inventory** (verified `.js.map` URLs and unpacked module summary).
4. **Authentication & Authorization Touchpoints** (login, OAuth/OIDC, SSO token exchange, JWT refresh, MFA/2FA, client-side route guards, feature flags).
5. **Scope Classification** (strictly separating in-scope first-party endpoints from out-of-scope third-party SDKs/CDNs).
6. **Potential Secret Indicators (Strictly Redacted)**.

## 3. Mandatory Credential Handling & Non-Use Policy
- **Treat every discovered API key, token, private key, or credential indicator as highly sensitive.**
- **NEVER display raw secret values** in notes, logs, or reports — always redact to `<REDACTED_SECRET:kind=...,len=...,sha256=...>`.
- **NEVER attempt to authenticate with, pivot using, or exercise exposed credentials** against internal or third-party services without explicit written authorization from the program owner. Report the exposure immediately with redacted location proof and rotation guidance.
