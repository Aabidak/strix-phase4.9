---
name: ctf/network_capture
description: Network Capture Analysis — educational authorized CTF analysis skill.
---

# Network Capture Analysis

Offline PCAP/PCAPNG triage via tshark: HTTP/DNS/TCP stream reconstruction, cleartext artifact extraction, and protocol framing inspection.

## Execution Boundaries
- Operate strictly on approved local artifacts or explicitly authorized training URLs.
- Never fabricate commands, tool outputs, PoCs, or flags.
- Record findings via `strix-ctf-intelligence-node` (`ctf_record_challenge_finding`) and verify independently via `ctf_verify_flag_7state` (proposer != verifier).
