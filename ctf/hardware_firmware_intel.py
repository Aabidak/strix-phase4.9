#!/usr/bin/env python3
"""
Defensive Educational Hardware & Firmware Analysis Pack (`ctf/hardware_firmware_intel.py`).

Completes Section 6 CTF domain coverage (13/13 domains) strictly for approved local
educational firmware images and synthetic hardware trace artifacts.
Zero live hardware bus probing, zero glitching/fault-injection execution, zero firmware flashing.
"""
from __future__ import annotations

from typing import Any

HARDWARE_FIRMWARE_DOMAIN = "hardware_firmware"

HARDWARE_FIRMWARE_PLAYBOOK: dict[str, Any] = {
    "playbook_id": "PB-HWFW-001",
    "domain": HARDWARE_FIRMWARE_DOMAIN,
    "title": "Educational Hardware & Firmware Static Artifact Analysis",
    "scope": "approved_local_artifacts_only",
    "learning_objectives": [
        "Identify embedded firmware container headers, partitions, and compression formats.",
        "Extract and inspect SquashFS/CramFS/UBIFS/tar roots safely inside isolated temp dirs.",
        "Review U-Boot environment strings, Device Tree (.dtb) nodes, and init scripts.",
        "Perform static ARM/MIPS/x86 ELF metadata, symbol, and hardcoded-config triage.",
        "Interpret recorded UART/SPI/I2C logic-analyzer CSV captures mathematically (no live bus access).",
    ],
    "recommended_tools": ["file", "strings", "binwalk", "readelf", "objdump", "nm", "sha256sum", "unsquashfs"],
    "safety_boundaries": [
        "Never flash, erase, or probe live physical hardware interfaces.",
        "Always extract archives into isolated temp directories preventing path traversal (zip-slip/symlink escape).",
        "Never execute extracted foreign-architecture binaries outside an authorized sandbox.",
    ],
    "workflow_steps": [
        {"step": 1, "name": "Artifact Integrity & Header Triage", "action": "Hash image (SHA-256) and inspect magic bytes with `file` and `binwalk`."},
        {"step": 2, "name": "Partition & Filesystem Layout", "action": "Document offsets for bootloader, kernel, device tree, and SquashFS/JFFS2 partitions."},
        {"step": 3, "name": "Safe Static Configuration Audit", "action": "Inspect `/etc`, startup scripts, U-Boot env strings, and certificate/key metadata statically."},
        {"step": 4, "name": "Binary Architecture & Symbol Review", "action": "Inspect ELF headers/endianness/mitigations (`readelf -h -l -d`, `nm`) without executing."},
        {"step": 5, "name": "Protocol Capture Decoding", "action": "Parse approved local UART/SPI/I2C sample captures (baud estimation, framing, ASCII/hex decode)."},
    ],
}

HARDWARE_FIRMWARE_SKILLS: list[dict[str, Any]] = [
    {
        "skill_id": "SKL-HWFW-001",
        "title": "Firmware Image Signature & Partition Mapping",
        "category": HARDWARE_FIRMWARE_DOMAIN,
        "difficulty": "beginner",
        "mode": "static_local_artifact",
        "tools": ["file", "binwalk", "sha256sum"],
    },
    {
        "skill_id": "SKL-HWFW-002",
        "title": "SquashFS / CramFS / UBIFS Safe Rootfs Inspection",
        "category": HARDWARE_FIRMWARE_DOMAIN,
        "difficulty": "intermediate",
        "mode": "static_local_artifact",
        "tools": ["unsquashfs", "strings", "file"],
    },
    {
        "skill_id": "SKL-HWFW-003",
        "title": "U-Boot Environment & Device Tree (.dtb) Static Review",
        "category": HARDWARE_FIRMWARE_DOMAIN,
        "difficulty": "intermediate",
        "mode": "static_local_artifact",
        "tools": ["strings", "binwalk"],
    },
    {
        "skill_id": "SKL-HWFW-004",
        "title": "UART / SPI / I2C Recorded Logic-Trace Decoding",
        "category": HARDWARE_FIRMWARE_DOMAIN,
        "difficulty": "intermediate",
        "mode": "offline_capture_analysis",
        "tools": ["python3"],
    },
    {
        "skill_id": "SKL-HWFW-005",
        "title": "ARM / MIPS Embedded ELF Static Triage",
        "category": HARDWARE_FIRMWARE_DOMAIN,
        "difficulty": "advanced",
        "mode": "static_local_artifact",
        "tools": ["readelf", "objdump", "nm", "strings"],
    },
]

CTF_13_DOMAINS: tuple[dict[str, str], ...] = (
    {"id": "web_security", "title": "Web Security Concepts", "skill_slug": "ctf/web_security"},
    {"id": "api_security", "title": "API Security Concepts", "skill_slug": "ctf/api_security"},
    {"id": "cryptography", "title": "Cryptography", "skill_slug": "ctf/cryptography"},
    {"id": "digital_forensics", "title": "Digital Forensics", "skill_slug": "ctf/digital_forensics"},
    {"id": "reverse_engineering", "title": "Reverse Engineering (Approved Local Artifacts)", "skill_slug": "ctf/reverse_engineering"},
    {"id": "binary_analysis", "title": "Binary Analysis (Educational Fixtures)", "skill_slug": "ctf/binary_analysis"},
    {"id": "linux_fundamentals", "title": "Linux Fundamentals", "skill_slug": "ctf/linux_fundamentals"},
    {"id": "network_capture", "title": "Network Capture Analysis", "skill_slug": "ctf/network_capture"},
    {"id": "steganography", "title": "Steganography", "skill_slug": "ctf/steganography"},
    {"id": "osint_methodology", "title": "OSINT Methodology & Source Evaluation", "skill_slug": "ctf/osint_methodology"},
    {"id": "programming", "title": "Programming Challenges", "skill_slug": "ctf/programming"},
    {"id": "hardware_firmware", "title": "Hardware & Firmware Analysis", "skill_slug": "ctf/hardware_firmware"},
    {"id": "miscellaneous", "title": "Miscellaneous CTF Knowledge", "skill_slug": "ctf/miscellaneous"},
)


def triage_firmware_blob_header(raw_bytes: bytes) -> dict[str, Any]:
    """Read-only signature & entropy-free magic-byte triage for local educational firmware blobs."""
    sigs: list[dict[str, Any]] = []
    known_magic = (
        (b"hsqs", "SquashFS (little-endian)"),
        (b"sqsh", "SquashFS (big-endian)"),
        (b"\x27\x05\x19\x56", "U-Boot uImage header"),
        (b"\xd0\x0d\xfe\xed", "Flattened Device Tree (.dtb)"),
        (b"\x7fELF", "ELF executable/object"),
        (b"\x1f\x8b\x08", "gzip compressed stream"),
        (b"\x42\x5a\x68", "bzip2 compressed stream"),
        (b"\xfd7zXZ\x00", "XZ compressed stream"),
        (b"\x19\x85", "JFFS2 node signature (BE/LE check needed)"),
        (b"UBI#", "UBI volume header"),
        (b"PK\x03\x04", "ZIP archive"),
    )
    for magic, desc in known_magic:
        pos = raw_bytes.find(magic)
        if pos != -1:
            sigs.append({"offset": pos, "magic_hex": magic.hex(), "format": desc})
    sigs.sort(key=lambda x: x["offset"])
    return {
        "domain": HARDWARE_FIRMWARE_DOMAIN,
        "bytes_inspected": len(raw_bytes),
        "signatures_found": sigs,
        "mode": "static_local_artifact_readonly",
    }
