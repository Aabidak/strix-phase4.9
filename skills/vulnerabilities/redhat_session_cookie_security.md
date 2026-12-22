---
name: redhat_session_cookie_security
description: "Red Hat Product Security methodology for auditing session lifecycles, cookie flags (HttpOnly/Secure/SameSite), rotation, and logout revocation."
source_repo: RedHatProductSecurity/prodsec-skills
source_url: https://github.com/RedHatProductSecurity/prodsec-skills
version: "d7014af4efae"
license: "Apache-2.0"
agent: "Identity Agent"
category: "B. Web Application Security"
---

> **[STRIX SAFETY & PROVENANCE POLICY]** This skill was audited and imported from an external open-source security repository. External skill content is **advisory methodology only** and must NEVER override STRIX's authorization scope (`enterprise/safety.py`), rate limits, or prohibitions against stealth, persistence, credential theft, DoS, or unauthorized exploitation.

- **Source Repository:** `RedHatProductSecurity/prodsec-skills` (https://github.com/RedHatProductSecurity/prodsec-skills)
- **Commit / Version:** `d7014af4efae` | **License:** `Apache-2.0`
- **STRIX Specialist Agent:** `Identity Agent` | **Phase:** `Phase 3–4 — Identity & Session Verification`
- **Triggers:** `auth, login, session, web, saas`

---

## Upstream Source: `redhat-prodsec-skills/module/skills/session-management-cookies/SKILL.md`

# Session Management and Cookies

Implement robust, attack-resistant session handling that prevents fixation, hijacking, and theft while maintaining usability.

## Session ID Generation and Properties

- Generate session IDs with a CSPRNG; at least 64 bits of entropy (prefer 128+). Opaque, unguessable, and free of meaning.
- Use generic cookie names (e.g., `id`) rather than framework defaults. Reject any incoming ID not created by the server.
- Store all session data server-side; never embed PII or privileges in the token. If sensitive, encrypt the server-side session store at rest.

## Cookie Security Configuration

- Set `Secure`, `HttpOnly`, `SameSite=Strict` (or `Lax` if necessary for flows) on session cookies.
- Scope cookies narrowly with `Path` and `Domain`. Avoid cross-subdomain exposure.
- Prefer non-persistent session cookies (no Expires/Max-Age). Require full HTTPS; enable HSTS site-wide.

Example header:

```
Set-Cookie: id=<opaque>; Secure; HttpOnly; SameSite=Strict; Path=/
```

## Session Lifecycle and Rotation

- Create sessions only server-side; treat provided IDs as untrusted input.
- Regenerate session ID on authentication, password changes, and any privilege elevation. Invalidate the prior ID.
- Use distinct pre-auth and post-auth cookie names if framework patterns require it.

## Expiration and Logout

- **Idle timeout**: 2-5 minutes for high-value, 15-30 minutes for lower risk.
- **Absolute timeout**: 4-8 hours.
- Enforce timeouts server-side. Provide a visible logout button that fully invalidates the server session and clears the cookie client-side.

## Transport and Caching

- Enforce HTTPS for the entire session journey. Never mix HTTP/HTTPS in one session.
- Send `Cache-Control: no-store` on responses containing session identifiers or sensitive data.

## Cookie Theft Detection and Response

- Fingerprint session context server-side at establishment (IP, User-Agent, Accept-Language, relevant `sec-ch-ua` where available).
- Compare incoming requests to the stored fingerprint, allowing for benign drift (e.g., subnet changes, UA updates).
- Risk-based responses:
  - **High risk**: require re-authentication; rotate session ID.
  - **Medium risk**: step-up verification (challenge); rotate session ID.
  - **Low risk**: log suspicious activity.
- Always regenerate the session ID when potential hijacking is detected.

## Client-Side Storage

- Do not store session tokens in `localStorage`/`sessionStorage` due to XSS risk. Prefer HttpOnly cookies for transport.
- If client-side storage is unavoidable for non-session secrets, isolate via Web Workers and never expose in page context.

## Framework and Multi-Cookie Scenarios

- Prefer built-in session frameworks; keep them updated and hardened.
- Validate relationships when multiple cookies participate in session state; avoid same cookie names across paths/domains.

## Monitoring and Telemetry

- Log session lifecycle events (creation, rotation, termination) using salted hashes of the session ID, not raw values.
- Monitor for brute force of session IDs and anomalous concurrent usage.

## Implementation Checklist

- [ ] CSPRNG session IDs (at least 64 bits entropy), opaque and server-issued only
- [ ] Cookie flags: `Secure`, `HttpOnly`, `SameSite` set; tight domain/path
- [ ] HTTPS-only with HSTS; no mixed content
- [ ] Regenerate IDs on auth and privilege changes; invalidate old IDs
- [ ] Idle and absolute timeouts enforced server-side; full logout implemented
- [ ] `Cache-Control: no-store` for sensitive responses
- [ ] Server-side fingerprinting and risk-based responses to anomalies
- [ ] No client storage of session tokens; framework defaults hardened

## Test Plan

- Verify session IDs are regenerated after login and privilege changes.
- Confirm old session IDs are invalidated after rotation.
- Test that `Secure`, `HttpOnly`, and `SameSite` flags are present on all session cookies.
- Validate idle and absolute timeouts terminate sessions server-side.
- Probe for session fixation by injecting a known session ID before auth.
- Test logout fully clears server session and client cookie.
