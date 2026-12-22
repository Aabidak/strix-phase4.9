---
name: websockets_sse_realtime_audit
description: Defensive VAPT methodology for WebSockets, Socket.IO, and Server-Sent Events (SSE) covering handshake auth, origin checks, channel isolation, and message limits
---

# WebSockets & Server-Sent Events (SSE) Security Audit

Verify authentication, authorization, origin binding, and resource safety on real-time bidirectional and streaming channels.

## 1. Handshake Authentication & Origin Binding (CWE-346 / CWE-1385)
- Confirm WebSocket upgrades (`Upgrade: websocket`) validate the `Origin` header strictly against an allowlist when cookie authentication is used to prevent Cross-Site WebSocket Hijacking (CSWSH).
- Prefer short-lived one-time connection tickets or `Authorization` headers over long-lived bearer tokens in query strings (`?token=...`), which leak into proxy logs, browser history, and `Referer` headers (CWE-598).

## 2. Per-Message & Channel Authorization (CWE-862 / CWE-639)
- Verify subscribing to rooms, channels, or topics (`join`, `subscribe`, `room_id`, `org_id`) enforces server-side membership and tenant checks on every subscription request — not only at initial connection.
- Confirm privileged actions invoked over WebSocket RPC/events enforce role checks identical to REST endpoints.
- Verify session revocation, logout, or role downgrade actively terminates or re-authorizes long-lived WebSocket/SSE connections.

## 3. Input Validation & Resource Protection
- Confirm inbound frames enforce strict schema validation, output encoding (preventing stored/reflected XSS in chat/notification streams), max frame size caps, per-connection message rate limits, and connection-per-user ceilings.
