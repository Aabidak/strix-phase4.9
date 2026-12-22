---
name: advanced_access_control_audit
description: Defensive authorization and multi-tenant isolation audit covering BOLA/IDOR, BOPLA/mass assignment, BFLA, RBAC/ABAC/ReBAC policy invariants, and ORM-level remediations
---

# Advanced Access Control & Multi-Tenant Isolation Audit

Systematically verify that every endpoint, resolver, background job, and storage object enforces server-side authorization invariants across tenants, roles, and object ownership boundaries.

## 1. Core Authorization Invariants to Verify
- **Object-Level Authorization (CWE-639 / API1:2023)**: Every read, update, or delete on a resource ID (`id`, `uuid`, `slug`, `file_id`, `invoice_id`) must bind the query to the authenticated principal's `user_id` or `tenant_id` (e.g., `WHERE id = $1 AND tenant_id = $2`).
- **Property-Level Authorization (CWE-915 / API3:2023)**: Request DTOs/serializers must use explicit field allowlists. Internal or privileged attributes (`role`, `is_admin`, `tenant_id`, `plan`, `verified`, `balance`, `permissions`) must never be bound directly from client payloads or leaked in response DTOs.
- **Function-Level Authorization (CWE-862 / CWE-863 / API5:2023)**: Administrative, internal, export, and bulk endpoints must enforce explicit role/permission checks at the handler or policy layer — never rely on UI hiding, client-side routing, or HTTP method assumptions (`GET` vs `PUT`/`PATCH`/`DELETE`/`HEAD`).
- **Multi-Tenant Boundary Integrity**: Verify tenant context is derived strictly from signed server-side session/JWT claims (never from client-controlled headers like `X-Tenant-Id`, query strings, or body fields unless cross-checked against membership records).

## 2. High-Risk Architecture Patterns to Inspect
- Indirect object references via secondary keys (export jobs, report downloads, presigned URLs, webhook configs, GraphQL nested nodes, batch endpoints).
- Cache poisoning or cross-tenant cache bleed when CDN/Redis keys omit `tenant_id` or `user_id`.
- Missing authorization checks on WebSocket channels, SSE streams, and GraphQL subscriptions.
- Default-allow middleware ordering where newly added routes bypass auth decorators.

## 3. Verification & Counterevidence
- Confirm both sides of an authorization claim: locate the exact route/controller/resolver, trace how the principal is resolved, and inspect the database query or policy engine call.
- Separate **confirmed missing controls** (exact file/line or verified server behavior) from **theoretical risks** where an upstream gateway or row-level security (RLS) policy enforces isolation.

## 4. Concrete Defensive Remediations
- Enforce centralized policy-as-code (OPA, Casbin, Cedar, or framework guards) with **deny-by-default** routing.
- Enable database Row-Level Security (RLS) or mandatory tenant-scoped repository wrappers.
- Replace direct ORM model binding with strict typed input/output DTO schemas (Pydantic, Zod, Marshmallow, Java Records).
- Add automated regression tests asserting cross-user and cross-tenant `403 Forbidden` / `404 Not Found` enforcement for every route.
