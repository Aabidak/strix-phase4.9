---
name: advanced_database_and_data_layer_audit
description: Defensive database, ORM, query-layer, caching, and data-protection audit covering SQL/NoSQL injection prevention, RLS, least-privilege DB roles, and encryption at rest
---

# Advanced Database, ORM & Data-Layer Security Audit

Audit relational databases (PostgreSQL, MySQL, SQLite, MSSQL), NoSQL stores (MongoDB, Redis, Elasticsearch), and ORM query builders for injection, authorization, and data-exposure weaknesses (CWE-89, CWE-943, CWE-312).

## 1. Injection-Safe Query Construction (CWE-89 / CWE-943)
- Verify 100% of user-influenced values use bound/parameterized queries (`$1`, `?`, ORM bindings).
- Inspect dynamic identifiers that cannot be parameterized (`ORDER BY`, `GROUP BY`, column/table names, dynamic JSONB paths) for strict static allowlists.
- Audit raw SQL escape hatches (`raw()`, `extra()`, `text()`, `sequelize.query`, `$queryRawUnsafe`, `exec`) and NoSQL query objects (MongoDB `$where`, `$regex`, unvalidated dict/operator keys like `$ne`/`$gt` parsed from JSON bodies).
- Audit full-text search, LDAP, and XPath query builders for proper escaping and input typing.

## 2. Least-Privilege Database Access & Isolation
- Confirm application database users do not hold `SUPERUSER`, `DBA`, DDL (`DROP`/`ALTER`), or file-read/write privileges (`FILE`, `pg_read_server_files`, `xp_cmdshell`).
- Verify multi-tenant schemas enforce PostgreSQL Row-Level Security (RLS) or strict tenant-scoped repository layers.
- Verify Redis/Memcached/Elasticsearch instances require authentication, TLS, and private network binding (never exposed on `0.0.0.0` without auth).

## 3. Data Protection, Backups & PII Hygiene
- Confirm sensitive fields (tokens, recovery codes, PII, payment metadata) are encrypted or hashed at rest, masked in query logs, and excluded from analytics/error telemetry.
- Check cache key namespaces (`tenant:{tid}:user:{uid}:...`) to prevent cross-tenant data leakage.
