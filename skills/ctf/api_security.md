---
name: ctf/api_security
description: API Security Concepts — educational authorized CTF analysis skill.
---

# API Security Concepts

REST, OpenAPI/Swagger, GraphQL schema introspection, JWT structure verification, rate-limit and authorization boundary review in authorized labs.

## Execution Boundaries
- Operate strictly on approved local artifacts or explicitly authorized training URLs.
- Never fabricate commands, tool outputs, PoCs, or flags.
- Record findings via `strix-ctf-intelligence-node` (`ctf_record_challenge_finding`) and verify independently via `ctf_verify_flag_7state` (proposer != verifier).
