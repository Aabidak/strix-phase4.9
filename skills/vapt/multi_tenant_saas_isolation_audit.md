---
name: multi_tenant_saas_isolation_audit
description: Defensive VAPT methodology for multi-tenant SaaS applications covering tenant scoping, RBAC/ABAC boundaries, shared caches, exports, and plan entitlements
---

# Multi-Tenant SaaS Isolation Audit

Verify strict logical and cryptographic isolation between organizations, workspaces, and user roles in multi-tenant SaaS platforms.

## 1. Tenant Context Derivation (CWE-639 / CWE-284)
- Confirm the server derives `tenant_id` / `org_id` strictly from verified session or signed JWT claims — never trusting client-supplied headers (`X-Org-Id`, `X-Tenant-Id`), subdomains, or body parameters without checking active membership in the database.
- Check organization-switching endpoints verify active membership and invalidate or re-scope stale tokens when a user is removed or downgraded.

## 2. Cross-Tenant Data Paths to Inspect
- **Direct & Nested IDs**: Primary resources, nested comments/attachments, invite tokens, audit logs, webhook endpoints, and API keys.
- **Asynchronous & Background Flows**: CSV/PDF exports, scheduled reports, search indexes (Elasticsearch/Algolia/Meilisearch), and presigned S3/GCS URLs — verify every async job re-checks tenant ownership and scopes file keys by `tenant_id`.
- **Shared Caches & CDNs**: Confirm Redis/CDN cache keys include `tenant_id` (and `user_id`/`role` where applicable) to prevent cross-tenant cache bleed.

## 3. Role & Subscription Entitlement Invariants
- Verify role changes (Owner → Admin → Member → Viewer) take effect immediately on APIs rather than waiting for long-lived JWT expiry.
- Verify plan/tier gates (seat caps, feature flags, API quota limits) are enforced server-side on API handlers, not only hidden in frontend UI bundles.

## 4. Concrete Hardening Remediations
- Enforce PostgreSQL Row-Level Security (RLS) or mandatory tenant-scoped query builders (`WHERE tenant_id = $ctx_tenant`).
- Add automated CI integration tests using two seeded tenants (Tenant A & Tenant B) asserting `403`/`404` on every cross-tenant route.
