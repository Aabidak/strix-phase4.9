---
name: ctf/hardware_firmware
description: Hardware & Firmware Analysis — educational authorized CTF analysis skill.
---

# Hardware & Firmware Analysis

Defensive static analysis of approved local firmware images: magic-byte/partition mapping, SquashFS/UBIFS extraction, U-Boot env and DTB review, ARM/MIPS ELF triage, and offline UART/SPI/I2C CSV capture decoding.

## Execution Boundaries
- Operate strictly on approved local artifacts or explicitly authorized training URLs.
- Never fabricate commands, tool outputs, PoCs, or flags.
- Record findings via `strix-ctf-intelligence-node` (`ctf_record_challenge_finding`) and verify independently via `ctf_verify_flag_7state` (proposer != verifier).
