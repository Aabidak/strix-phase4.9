#!/usr/bin/env python3
"""
PROJECT STRIX — Mobile Application Security Audit & OWASP MASVS/MASTG Intelligence Engine
(`$STRIX_CTF_HOME/nexus/mobile_security_intelligence.py`).

Provides:
  1. Complete OWASP MASVS v2.1 / MASTG 24-Methodology Mobile Audit Catalog (all 8 MASVS domains).
  2. Curated Authoritative Mobile CVE & Advisory Catalog (Android, iOS, WebView, Flutter, React Native, SDKs).
  3. Isolated FTS5 Mobile Security Knowledge Base (`external_knowledge/mobile_security_kb.db`) built
     directly from cloned `OWASP/masvs` and `OWASP/mastg` sources with pinned git commit provenance.
  4. Verified Mobile Tool Discovery (`discover_mobile_tools`) covering host Kali + isolated `mobile-tools-venv`.
  5. Safe, Read-Only Static Mobile Artifact Auditor (`audit_mobile_artifact_static`) for `.apk`, `.dex`,
     `.ipa`, `.plist`, and mobile source trees (zero GUI popups, zero dynamic exploitation).
"""
from __future__ import annotations

import concurrent.futures
import datetime as _dt
import json
import os
import plistlib
import re
import shutil
import sqlite3
import subprocess
import tempfile
import time
import zipfile
from pathlib import Path
from typing import Any

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
MOBILE_SOURCES_DIR = STRIX_HOME / "external_knowledge" / "mobile_security_sources"
MOBILE_KB_PATH = STRIX_HOME / "external_knowledge" / "mobile_security_kb.db"
MOBILE_VENV_BIN = STRIX_HOME / "mobile-tools-venv" / "bin"
CVE_CACHE_DB = STRIX_HOME / "knowledge" / "cve_cache.db"

_EXTRA_MOBILE_PATHS = (
    str(MOBILE_VENV_BIN),
    __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "tools-venv/bin"),
    __import__("os").path.join(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_HOME") or "~/.strix"), "bin-tools"),
    "~/.local/bin",
    "/usr/local/bin",
    "/usr/bin",
    "/bin",
)

# ---------------------------------------------------------------------------
# 1. Verified Mobile Security Audit Tool Catalog (Host + Isolated Mobile Venv)
# ---------------------------------------------------------------------------
MOBILE_TOOL_CATALOG: dict[str, dict[str, Any]] = {
    "jadx": {"category": "Android Decompilation", "platforms": ["android"], "version_args": ["--version"], "safe_static": True, "repo": "https://github.com/skylot/jadx"},
    "apktool": {"category": "APK Resource & Smali Decoding", "platforms": ["android"], "version_args": ["--version"], "safe_static": True, "repo": "https://github.com/iBotPeaches/Apktool"},
    "smali": {"category": "Dalvik Assembler", "platforms": ["android"], "version_args": ["--version"], "safe_static": True, "repo": "https://github.com/JesusFreke/smali"},
    "baksmali": {"category": "Dalvik Disassembler", "platforms": ["android"], "version_args": ["--version"], "safe_static": True, "repo": "https://github.com/JesusFreke/smali"},
    "aapt": {"category": "APK Manifest & Asset Dumper", "platforms": ["android"], "version_args": ["version"], "safe_static": True, "repo": "https://android.googlesource.com/platform/frameworks/base"},
    "aapt2": {"category": "APK Manifest & Resource Inspector", "platforms": ["android"], "version_args": ["version"], "safe_static": True, "repo": "https://android.googlesource.com/platform/frameworks/base"},
    "apksigner": {"category": "APK Signature Verification (v1-v4)", "platforms": ["android"], "version_args": ["--version"], "safe_static": True, "repo": "https://android.googlesource.com/platform/tools/apksig"},
    "zipalign": {"category": "APK Archive Alignment Check", "platforms": ["android"], "version_args": ["-h"], "safe_static": True, "repo": "https://android.googlesource.com/platform/build"},
    "d2j-dex2jar": {"category": "DEX to JAR Converter", "platforms": ["android"], "version_args": ["--help"], "safe_static": True, "repo": "https://github.com/pxb1988/dex2jar"},
    "quark": {"category": "Android Behavioral Bytecode Analysis", "platforms": ["android"], "version_args": ["--version"], "safe_static": True, "repo": "https://github.com/quark-engine/quark-engine"},
    "apkleaks": {"category": "APK Endpoint, URI & Secret Scanner", "platforms": ["android"], "version_args": ["--version"], "safe_static": True, "repo": "https://github.com/dwisiswant0/apkleaks"},
    "apkid": {"category": "APK Compiler, Packer & Anti-VM Fingerprinting", "platforms": ["android"], "version_args": ["--version"], "safe_static": True, "repo": "https://github.com/rednaga/APKiD"},
    "bundletool": {"category": "Android App Bundle (.aab) Inspector", "platforms": ["android"], "version_args": ["version"], "safe_static": True, "repo": "https://github.com/google/bundletool"},
    "androguard": {"category": "APK/AXML/DEX Structural Analyzer", "platforms": ["android"], "version_args": ["--version"], "safe_static": True, "repo": "https://github.com/androguard/androguard"},
    "mobsfscan": {"category": "Android/iOS Semgrep+libsast SAST", "platforms": ["android", "ios"], "version_args": ["--version"], "safe_static": True, "repo": "https://github.com/MobSF/mobsfscan"},
    "frida": {"category": "Runtime Dynamic Instrumentation", "platforms": ["android", "ios"], "version_args": ["--version"], "safe_static": False, "repo": "https://github.com/frida/frida"},
    "frida-ps": {"category": "Frida Target Process Enumeration", "platforms": ["android", "ios"], "version_args": ["--version"], "safe_static": False, "repo": "https://github.com/frida/frida"},
    "objection": {"category": "Frida Runtime Mobile Exploration", "platforms": ["android", "ios"], "version_args": ["version"], "safe_static": False, "repo": "https://github.com/sensepost/objection"},
    "adb": {"category": "Android Debug Bridge (Authorized Device/Emulator)", "platforms": ["android"], "version_args": ["version"], "safe_static": False, "repo": "https://developer.android.com/tools/adb"},
    "keytool": {"category": "APK Certificate & Keystore Inspector", "platforms": ["android"], "version_args": ["-help"], "safe_static": True, "repo": "https://openjdk.org"},
    "rabin2": {"category": "ELF/Mach-O Binary Hardening (PIE/Canary/ARC)", "platforms": ["android", "ios", "flutter"], "version_args": ["-v"], "safe_static": True, "repo": "https://github.com/radareorg/radare2"},
    "radare2": {"category": "Native Library Disassembler (.so / Mach-O)", "platforms": ["android", "ios", "flutter"], "version_args": ["-v"], "safe_static": True, "repo": "https://github.com/radareorg/radare2"},
    "semgrep": {"category": "Multi-Language Mobile Source SAST", "platforms": ["android", "ios", "react_native", "flutter"], "version_args": ["--version"], "safe_static": True, "repo": "https://github.com/semgrep/semgrep"},
    "gitleaks": {"category": "Mobile Secret & API Key Detection", "platforms": ["android", "ios", "react_native", "flutter"], "version_args": ["version"], "safe_static": True, "repo": "https://github.com/gitleaks/gitleaks"},
    "trivy": {"category": "Mobile Dependency & Lockfile CVE Audit", "platforms": ["android", "ios", "react_native", "flutter"], "version_args": ["--version"], "safe_static": True, "repo": "https://github.com/aquasecurity/trivy"},
    "osv-scanner": {"category": "Gradle/CocoaPods/NPM/Pubspec OSV SCA", "platforms": ["android", "ios", "react_native", "flutter"], "version_args": ["--version"], "safe_static": True, "repo": "https://github.com/google/osv-scanner"},
    "yara": {"category": "Mobile Binary & SDK Signature Matching", "platforms": ["android", "ios", "flutter"], "version_args": ["--version"], "safe_static": True, "repo": "https://github.com/VirusTotal/yara"},
    "exiftool": {"category": "Bundled Media & Asset Metadata Audit", "platforms": ["android", "ios"], "version_args": ["-ver"], "safe_static": True, "repo": "https://github.com/exiftool/exiftool"},
    "pymobiledevice3": {"category": "iOS Device, Syslog, Crashlog & Backup Audit", "platforms": ["ios"], "version_args": ["version"], "safe_static": False, "repo": "https://github.com/doronz88/pymobiledevice3"},
    "lief": {"category": "iOS Mach-O & Android ELF Hardening Audit", "platforms": ["ios", "android", "flutter"], "version_args": ["--version"], "safe_static": True, "repo": "https://github.com/lief-project/LIEF"},
    "biplist": {"category": "iOS Binary Plist & Entitlements Inspector", "platforms": ["ios"], "version_args": ["--version"], "safe_static": True, "repo": "https://github.com/wooster/biplist"},
    "frida-trace": {"category": "Frida Dynamic ObjC/Swift/JNI API Tracing", "platforms": ["android", "ios"], "version_args": ["--version"], "safe_static": False, "repo": "https://github.com/frida/frida"},
    "rizin": {"category": "Mach-O & ELF Static Disassembly Framework", "platforms": ["android", "ios", "flutter"], "version_args": ["-v"], "safe_static": True, "repo": "https://github.com/rizinorg/rizin"},
}

# ---------------------------------------------------------------------------
# 2. Complete OWASP MASVS v2.1 / MASTG 24-Methodology Mobile Audit Catalog
# ---------------------------------------------------------------------------
MOBILE_MASVS_METHODOLOGIES: list[dict[str, Any]] = [
    # MASVS-STORAGE
    {
        "id": "masvs_storage_android_local",
        "masvs_id": "MASVS-STORAGE-1",
        "mastg_refs": ["MASTG-TEST-0001", "MASTG-TEST-0002", "MASTG-TEST-0004"],
        "domain": "MASVS-STORAGE",
        "platform": "android",
        "label": "Android Local Data Storage Audit (SharedPreferences, SQLite, External Storage)",
        "cwe_ids": ["CWE-312", "CWE-922"],
        "tools": ["jadx", "apktool", "semgrep", "mobsfscan"],
        "evidence_requirements": "Exact Java/Kotlin file & line writing plaintext PII/tokens outside EncryptedSharedPreferences/Keystore.",
        "remediation": "Use Jetpack Security EncryptedSharedPreferences / EncryptedFile backed by Android Keystore and SQLCipher for sensitive SQLite databases.",
    },
    {
        "id": "masvs_storage_ios_keychain_files",
        "masvs_id": "MASVS-STORAGE-1",
        "mastg_refs": ["MASTG-TEST-0052", "MASTG-TEST-0053", "MASTG-TEST-0056"],
        "domain": "MASVS-STORAGE",
        "platform": "ios",
        "label": "iOS Keychain Accessibility, UserDefaults & Data Protection Audit",
        "cwe_ids": ["CWE-312", "CWE-522"],
        "tools": ["semgrep", "mobsfscan", "gitleaks"],
        "evidence_requirements": "Swift/Obj-C source or Info.plist showing sensitive tokens in UserDefaults or kSecAttrAccessibleAlways.",
        "remediation": "Store credentials in iOS Keychain with kSecAttrAccessibleWhenUnlockedThisDeviceOnly and set NSFileProtectionComplete on sensitive files.",
    },
    {
        "id": "masvs_storage_backup_logs_clipboard",
        "masvs_id": "MASVS-STORAGE-2",
        "mastg_refs": ["MASTG-TEST-0003", "MASTG-TEST-0009", "MASTG-TEST-0055"],
        "domain": "MASVS-STORAGE",
        "platform": "cross_platform",
        "label": "Backup Exposure, Debug Logging, Clipboard & Screen Snapshot Leakage",
        "cwe_ids": ["CWE-530", "CWE-532", "CWE-200"],
        "tools": ["apktool", "aapt2", "jadx", "semgrep"],
        "evidence_requirements": "AndroidManifest allowBackup=true without exclusion rules, or Log.d/NSLog calls printing secrets/tokens.",
        "remediation": "Set android:allowBackup='false' or strict dataExtractionRules, strip debug logging in release builds, and apply FLAG_SECURE / blur overlays.",
    },
    # MASVS-CRYPTO
    {
        "id": "masvs_crypto_weak_algorithms",
        "masvs_id": "MASVS-CRYPTO-1",
        "mastg_refs": ["MASTG-TEST-0013", "MASTG-TEST-0014", "MASTG-TEST-0061"],
        "domain": "MASVS-CRYPTO",
        "platform": "cross_platform",
        "label": "Deprecated Ciphers, ECB Mode & Weak Hash Function Audit",
        "cwe_ids": ["CWE-327", "CWE-328"],
        "tools": ["jadx", "semgrep", "mobsfscan", "quark"],
        "evidence_requirements": "Cipher.getInstance('AES/ECB/...') or MD5/SHA1/DES/RC4 usage on security-sensitive data.",
        "remediation": "Migrate to AES-256-GCM / ChaCha20-Poly1305 AEAD ciphers and SHA-256/Argon2id for hashing/KDFs.",
    },
    {
        "id": "masvs_crypto_hardcoded_keys",
        "masvs_id": "MASVS-CRYPTO-2",
        "mastg_refs": ["MASTG-TEST-0012", "MASTG-TEST-0060"],
        "domain": "MASVS-CRYPTO",
        "platform": "cross_platform",
        "label": "Hardcoded Cryptographic Keys, Static IVs & Embedded API Secrets",
        "cwe_ids": ["CWE-798", "CWE-329", "CWE-321"],
        "tools": ["apkleaks", "gitleaks", "jadx", "apktool"],
        "evidence_requirements": "Redacted proof of hardcoded SecretKeySpec, static IvParameterSpec, or embedded private key/API credential.",
        "remediation": "Generate per-device keys inside Android Keystore / iOS Secure Enclave with unique random nonces; move third-party API secrets server-side.",
    },
    {
        "id": "masvs_crypto_prng_keystore",
        "masvs_id": "MASVS-CRYPTO-2",
        "mastg_refs": ["MASTG-TEST-0015", "MASTG-TEST-0062"],
        "domain": "MASVS-CRYPTO",
        "platform": "cross_platform",
        "label": "Keystore Hardware-Backing & CSPRNG Hygiene Audit",
        "cwe_ids": ["CWE-338", "CWE-320"],
        "tools": ["jadx", "semgrep", "mobsfscan"],
        "evidence_requirements": "Use of java.util.Random / rand() / unseeded PRNG for tokens or non-hardware-backed key storage.",
        "remediation": "Use SecureRandom (Android) / SecRandomCopyBytes (iOS) and StrongBox/Secure Enclave hardware-backed key generation.",
    },
    # MASVS-AUTH
    {
        "id": "masvs_auth_biometric_binding",
        "masvs_id": "MASVS-AUTH-2",
        "mastg_refs": ["MASTG-TEST-0018", "MASTG-TEST-0064"],
        "domain": "MASVS-AUTH",
        "platform": "cross_platform",
        "label": "Biometric Authentication CryptoObject & LocalAuth Binding Audit",
        "cwe_ids": ["CWE-287", "CWE-305"],
        "tools": ["jadx", "semgrep", "frida", "objection"],
        "evidence_requirements": "BiometricPrompt / LAContext.evaluatePolicy relying solely on boolean callback without cryptographic key unlock.",
        "remediation": "Bind BiometricPrompt to a Keystore-backed CryptoObject (BIOMETRIC_STRONG) or SecAccessControl with biometryCurrentSet.",
    },
    {
        "id": "masvs_auth_oauth_pkce_sessions",
        "masvs_id": "MASVS-AUTH-1",
        "mastg_refs": ["MASTG-TEST-0016", "MASTG-TEST-0017"],
        "domain": "MASVS-AUTH",
        "platform": "cross_platform",
        "label": "Mobile OAuth 2.0 / OIDC PKCE, Refresh Token & Session Lifecycle Audit",
        "cwe_ids": ["CWE-345", "CWE-613"],
        "tools": ["jadx", "apkleaks", "semgrep"],
        "evidence_requirements": "Missing PKCE (S256), embedded WebView OAuth login (violating RFC 8252), or unrevoked refresh tokens on logout.",
        "remediation": "Enforce Authorization Code Flow + PKCE via Chrome Custom Tabs / ASWebAuthenticationSession and revoke tokens server-side on logout.",
    },
    {
        "id": "masvs_auth_stepup_backend_enforcement",
        "masvs_id": "MASVS-AUTH-3",
        "mastg_refs": ["MASTG-TEST-0017", "MASTG-TEST-0063"],
        "domain": "MASVS-AUTH",
        "platform": "cross_platform",
        "label": "Client-Side Auth Gate vs Server-Side Authorization Verification",
        "cwe_ids": ["CWE-602", "CWE-863"],
        "tools": ["jadx", "semgrep", "frida"],
        "evidence_requirements": "Sensitive API endpoint or screen guarded only by client-side PIN/biometric flag without server-verified token.",
        "remediation": "Enforce authentication, MFA step-up, and role/ownership checks authoritatively on the backend API.",
    },
    # MASVS-NETWORK
    {
        "id": "masvs_network_android_nsc_cleartext",
        "masvs_id": "MASVS-NETWORK-1",
        "mastg_refs": ["MASTG-TEST-0024", "MASTG-TEST-0025"],
        "domain": "MASVS-NETWORK",
        "platform": "android",
        "label": "Android network_security_config.xml & Cleartext Traffic Audit",
        "cwe_ids": ["CWE-319", "CWE-295"],
        "tools": ["apktool", "aapt2", "androguard", "mobsfscan"],
        "evidence_requirements": "usesCleartextTraffic=true, <base-config cleartextTrafficPermitted='true'>, or user trust-anchors in release.",
        "remediation": "Disable cleartext traffic globally in network_security_config.xml and restrict trust-anchors to system CAs in release builds.",
    },
    {
        "id": "masvs_network_ios_ats",
        "masvs_id": "MASVS-NETWORK-1",
        "mastg_refs": ["MASTG-TEST-0065", "MASTG-TEST-0066"],
        "domain": "MASVS-NETWORK",
        "platform": "ios",
        "label": "iOS App Transport Security (ATS) & Info.plist Exception Audit",
        "cwe_ids": ["CWE-319", "CWE-295"],
        "tools": ["semgrep", "mobsfscan"],
        "evidence_requirements": "Info.plist containing NSAllowsArbitraryLoads=true or overly broad insecure HTTP domain exceptions.",
        "remediation": "Remove NSAllowsArbitraryLoads and enforce TLS 1.2+ with forward secrecy for all API domains.",
    },
    {
        "id": "masvs_network_tls_validation_pinning",
        "masvs_id": "MASVS-NETWORK-2",
        "mastg_refs": ["MASTG-TEST-0021", "MASTG-TEST-0022", "MASTG-TEST-0067"],
        "domain": "MASVS-NETWORK",
        "platform": "cross_platform",
        "label": "Custom TrustManager, HostnameVerifier & Certificate Pinning Audit",
        "cwe_ids": ["CWE-295", "CWE-297"],
        "tools": ["jadx", "semgrep", "mobsfscan", "quark"],
        "evidence_requirements": "Empty X509TrustManager.checkServerTrusted(), AllowAllHostnameVerifier, WebView handler.proceed(), or badCertificateCallback=true.",
        "remediation": "Remove permissive TLS overrides, enforce default OS hostname & chain validation, and implement SPKI pinning with backup pins where required.",
    },
    # MASVS-PLATFORM
    {
        "id": "masvs_platform_android_ipc_exported",
        "masvs_id": "MASVS-PLATFORM-1",
        "mastg_refs": ["MASTG-TEST-0029", "MASTG-TEST-0030"],
        "domain": "MASVS-PLATFORM",
        "platform": "android",
        "label": "Android Exported Components (Activity, Service, Receiver, Provider) & Intent Audit",
        "cwe_ids": ["CWE-926", "CWE-927"],
        "tools": ["apktool", "aapt2", "androguard", "jadx", "quark"],
        "evidence_requirements": "Exported component manifest declaration + code path accepting untrusted Intent extras without signature permission.",
        "remediation": "Set android:exported='false' on internal components; protect intentionally exported IPC with signature-level permissions and strict input validation.",
    },
    {
        "id": "masvs_platform_content_provider_injection",
        "masvs_id": "MASVS-PLATFORM-1",
        "mastg_refs": ["MASTG-TEST-0029", "MASTG-TEST-0031"],
        "domain": "MASVS-PLATFORM",
        "platform": "android",
        "label": "Android ContentProvider SQL Injection & File Path Traversal Audit",
        "cwe_ids": ["CWE-89", "CWE-22"],
        "tools": ["jadx", "apktool", "semgrep"],
        "evidence_requirements": "Exported ContentProvider passing unvalidated projection/selection to SQLite or uncanonicalized Uri.getLastPathSegment() to openFile().",
        "remediation": "Use parameterized SQL queries, validate canonical file paths against an explicit base directory, and scope FileProvider paths strictly.",
    },
    {
        "id": "masvs_platform_webview_js_bridge",
        "masvs_id": "MASVS-PLATFORM-2",
        "mastg_refs": ["MASTG-TEST-0031", "MASTG-TEST-0032", "MASTG-TEST-0076"],
        "domain": "MASVS-PLATFORM",
        "platform": "cross_platform",
        "label": "Android WebView & iOS WKWebView JavaScript Bridge / File Access Audit",
        "cwe_ids": ["CWE-749", "CWE-79"],
        "tools": ["jadx", "semgrep", "mobsfscan", "quark"],
        "evidence_requirements": "addJavascriptInterface / WKScriptMessageHandler exposed to untrusted origins or setAllowUniversalAccessFromFileURLs(true).",
        "remediation": "Disable file URL access, validate URL schemes/origins against a strict allowlist before loading, and never expose privileged native bridges to untrusted pages.",
    },
    {
        "id": "masvs_platform_deeplinks_url_schemes",
        "masvs_id": "MASVS-PLATFORM-1",
        "mastg_refs": ["MASTG-TEST-0028", "MASTG-TEST-0075"],
        "domain": "MASVS-PLATFORM",
        "platform": "cross_platform",
        "label": "Deep Links, Custom URL Schemes, App Links & Universal Links Hijacking Audit",
        "cwe_ids": ["CWE-939", "CWE-601"],
        "tools": ["apktool", "aapt2", "jadx", "apkleaks"],
        "evidence_requirements": "Unverified custom scheme handling sensitive callbacks/URLs without assetlinks.json / apple-app-site-association verification.",
        "remediation": "Migrate sensitive links to verified Android App Links (autoVerify=true) / iOS Universal Links and strictly validate all URI parameters.",
    },
    # MASVS-CODE
    {
        "id": "masvs_code_android_signing_debuggable",
        "masvs_id": "MASVS-CODE-1",
        "mastg_refs": ["MASTG-TEST-0038", "MASTG-TEST-0039", "MASTG-TEST-0040"],
        "domain": "MASVS-CODE",
        "platform": "android",
        "label": "APK Signature Schemes (v1-v4), Debuggable Flag & Release Hardening Audit",
        "cwe_ids": ["CWE-489", "CWE-347"],
        "tools": ["apksigner", "aapt2", "apktool", "keytool"],
        "evidence_requirements": "apksigner output missing v2/v3 signatures, debug key signing, or android:debuggable='true' in manifest.",
        "remediation": "Sign release builds with APK Signature Scheme v2/v3+, disable debuggable mode, and enable R8/ProGuard code shrinking.",
    },
    {
        "id": "masvs_code_native_binary_hardening",
        "masvs_id": "MASVS-CODE-4",
        "mastg_refs": ["MASTG-TEST-0041", "MASTG-TEST-0080", "MASTG-TEST-0081"],
        "domain": "MASVS-CODE",
        "platform": "cross_platform",
        "label": "Native ELF (.so) & Mach-O Binary Hardening (PIE, NX, RELRO, Canary, ARC)",
        "cwe_ids": ["CWE-119", "CWE-693"],
        "tools": ["rabin2", "radare2", "yara"],
        "evidence_requirements": "rabin2 -I output showing missing PIE, NX, Stack Canary, RELRO, or ARC on shipped native libraries.",
        "remediation": "Compile native Android/iOS binaries with -fPIE -pie, -fstack-protector-strong, full RELRO, NX, and ARC enabled.",
    },
    {
        "id": "masvs_code_sdk_dependency_cves",
        "masvs_id": "MASVS-CODE-3",
        "mastg_refs": ["MASTG-TEST-0042", "MASTG-TEST-0082"],
        "domain": "MASVS-CODE",
        "platform": "cross_platform",
        "label": "Third-Party Mobile SDK, Gradle, CocoaPods, NPM & Pubspec CVE Audit",
        "cwe_ids": ["CWE-1104", "CWE-1395"],
        "tools": ["trivy", "osv-scanner", "jadx"],
        "evidence_requirements": "Verified lockfile/manifest library version matching a confirmed CVE/OSV advisory range.",
        "remediation": "Upgrade vulnerable SDKs/transitive dependencies to patched versions and enforce automated SCA checks in CI.",
    },
    # MASVS-RESILIENCE
    {
        "id": "masvs_resilience_integrity_runtime_controls",
        "masvs_id": "MASVS-RESILIENCE-1",
        "mastg_refs": ["MASTG-TEST-0045", "MASTG-TEST-0046", "MASTG-TEST-0088"],
        "domain": "MASVS-RESILIENCE",
        "platform": "cross_platform",
        "label": "Play Integrity / App Attest, Anti-Tampering & Debugger Detection Review",
        "cwe_ids": ["CWE-693", "CWE-353"],
        "tools": ["jadx", "rabin2", "frida", "objection"],
        "evidence_requirements": "Presence/absence of server-verified Play Integrity / DeviceCheck App Attest for high-risk financial/sensitive flows.",
        "remediation": "Use server-verified Play Integrity API (Android) and App Attest (iOS) rather than relying solely on client-side root/jailbreak checks.",
    },
    {
        "id": "masvs_resilience_cross_platform_bundles",
        "masvs_id": "MASVS-RESILIENCE-3",
        "mastg_refs": ["MASTG-TEST-0048", "MASTG-TEST-0091"],
        "domain": "MASVS-RESILIENCE",
        "platform": "cross_platform",
        "label": "Flutter (libapp.so), React Native (Hermes/Bundle) & Cordova Asset Exposure Audit",
        "cwe_ids": ["CWE-200", "CWE-798"],
        "tools": ["apktool", "radare2", "rabin2", "gitleaks", "apkleaks"],
        "evidence_requirements": "Unminified source maps, exposed .env files in flutter_assets/www/, or insecure MethodChannel/Cordova plugin bridges.",
        "remediation": "Strip source maps and .env files from mobile bundles, enable Hermes bytecode / Dart obfuscation, and validate all native bridge inputs.",
    },
    # MASVS-PRIVACY
    {
        "id": "masvs_privacy_permissions_least_privilege",
        "masvs_id": "MASVS-PRIVACY-1",
        "mastg_refs": ["MASTG-TEST-0026", "MASTG-TEST-0071"],
        "domain": "MASVS-PRIVACY",
        "platform": "cross_platform",
        "label": "Dangerous Permissions, Background Location & Least-Privilege Audit",
        "cwe_ids": ["CWE-250", "CWE-276"],
        "tools": ["aapt2", "apktool", "androguard"],
        "evidence_requirements": "Manifest/Info.plist requesting dangerous permissions (SMS, Contacts, Fine Location, All Files) unused by core features.",
        "remediation": "Remove unnecessary dangerous permissions, use scoped storage / photo picker APIs, and justify every Privacy Usage Description.",
    },
    {
        "id": "masvs_privacy_pii_sdk_telemetry",
        "masvs_id": "MASVS-PRIVACY-2",
        "mastg_refs": ["MASTG-TEST-0006", "MASTG-TEST-0058"],
        "domain": "MASVS-PRIVACY",
        "platform": "cross_platform",
        "label": "Third-Party Analytics SDK Tracking & Hardware Identifier Leakage Audit",
        "cwe_ids": ["CWE-359", "CWE-200"],
        "tools": ["jadx", "apkleaks", "quark"],
        "evidence_requirements": "Collection/transmission of IMEI, MAC, Android ID, or unredacted PII to analytics/ad SDKs.",
        "remediation": "Avoid persistent hardware identifiers, minimize PII in telemetry payloads, and enforce user consent gating.",
    },
    {
        "id": "masvs_privacy_backend_cloud_exposure",
        "masvs_id": "MASVS-PRIVACY-3",
        "mastg_refs": ["MASTG-TEST-0012", "MASTG-TEST-0024"],
        "domain": "MASVS-PRIVACY",
        "platform": "cross_platform",
        "label": "Exposed Firebase Realtime DB, Cloud Storage Buckets & Mobile API Endpoints",
        "cwe_ids": ["CWE-284", "CWE-798"],
        "tools": ["apkleaks", "gitleaks", "apktool"],
        "evidence_requirements": "Extracted Firebase URLs, S3/GCS bucket names, or staging API endpoints from APK/IPA strings/configs (authorized verification only).",
        "remediation": "Enforce strict Firebase Security Rules / App Check, remove staging URLs from release configs, and scope cloud keys strictly.",
    },
    # Extended Deep Mobile Methodologies (25..36)
    {
        "id": "masvs_platform_android_pending_intent_hijack",
        "masvs_id": "MASVS-PLATFORM-1",
        "mastg_refs": ["MASTG-TEST-0029", "MASTG-TEST-0030"],
        "domain": "MASVS-PLATFORM",
        "platform": "android",
        "label": "Android Mutable PendingIntent & Implicit Broadcast Interception Audit",
        "cwe_ids": ["CWE-927", "CWE-926"],
        "tools": ["jadx", "mobsfscan", "semgrep", "quark"],
        "evidence_requirements": "PendingIntent created with FLAG_MUTABLE and implicit base Intent without explicit component/package target.",
        "remediation": "Use PendingIntent.FLAG_IMMUTABLE by default and always populate explicit package/component names on PendingIntents.",
    },
    {
        "id": "masvs_platform_android_tapjacking_overlay",
        "masvs_id": "MASVS-PLATFORM-3",
        "mastg_refs": ["MASTG-TEST-0035"],
        "domain": "MASVS-PLATFORM",
        "platform": "android",
        "label": "Android Tapjacking & Screen Overlay Protection Audit",
        "cwe_ids": ["CWE-1021"],
        "tools": ["apktool", "jadx", "mobsfscan"],
        "evidence_requirements": "Sensitive consent/payment/auth activities missing filterTouchesWhenObscured='true' or setHideOverlayWindows(true).",
        "remediation": "Enable android:filterTouchesWhenObscured='true' and Window.setHideOverlayWindows(true) on sensitive UI screens.",
    },
    {
        "id": "masvs_platform_android_fileprovider_zipslip",
        "masvs_id": "MASVS-PLATFORM-1",
        "mastg_refs": ["MASTG-TEST-0029", "MASTG-TEST-0031"],
        "domain": "MASVS-PLATFORM",
        "platform": "android",
        "label": "Android FileProvider Scope & Zip Slip Archive Extraction Audit",
        "cwe_ids": ["CWE-22", "CWE-552"],
        "tools": ["apktool", "jadx", "semgrep", "mobsfscan"],
        "evidence_requirements": "file_paths.xml exposing <root-path> or ZipInputStream writing ZipEntry.getName() without canonical directory prefix verification.",
        "remediation": "Restrict FileProvider to narrow <files-path>/<cache-path> subdirectories and validate canonical output paths before archive extraction.",
    },
    {
        "id": "masvs_code_android_dynamic_code_loading",
        "masvs_id": "MASVS-CODE-4",
        "mastg_refs": ["MASTG-TEST-0043"],
        "domain": "MASVS-CODE",
        "platform": "android",
        "label": "Unsafe Android Dynamic Code Loading (DexClassLoader / System.load)",
        "cwe_ids": ["CWE-470", "CWE-494"],
        "tools": ["jadx", "quark", "semgrep"],
        "evidence_requirements": "DexClassLoader, PathClassLoader, or System.load() loading writable/external-storage DEX/SO files without signature check.",
        "remediation": "Avoid dynamic code loading from writable directories; verify cryptographic signatures and use Play Feature Delivery.",
    },
    {
        "id": "masvs_platform_ios_universal_links_aasa",
        "masvs_id": "MASVS-PLATFORM-1",
        "mastg_refs": ["MASTG-TEST-0075"],
        "domain": "MASVS-PLATFORM",
        "platform": "ios",
        "label": "iOS Universal Links (AASA), App Extensions & Handoff Exposure Audit",
        "cwe_ids": ["CWE-939", "CWE-601"],
        "tools": ["semgrep", "mobsfscan"],
        "evidence_requirements": "Unvalidated NSUserActivity / application(_:continue:restorationHandler:) URL routing or overly permissive applinks entitlements.",
        "remediation": "Validate incoming Universal Link hosts, paths, and query parameters strictly and scope associated-domains narrowly.",
    },
    {
        "id": "masvs_storage_ios_pasteboard_appgroups",
        "masvs_id": "MASVS-STORAGE-2",
        "mastg_refs": ["MASTG-TEST-0054", "MASTG-TEST-0055"],
        "domain": "MASVS-STORAGE",
        "platform": "ios",
        "label": "iOS UIPasteboard, Keyboard Cache & Shared App Group Container Audit",
        "cwe_ids": ["CWE-200", "CWE-312"],
        "tools": ["semgrep", "mobsfscan"],
        "evidence_requirements": "Sensitive fields without autocorrectionType=.no / isSecureTextEntry=true, or secrets placed on global UIPasteboard without localOnly+expiration.",
        "remediation": "Mark sensitive inputs secure, disable keyboard caching, and use UIPasteboard.setItems with localOnly and short expirationDate.",
    },
    {
        "id": "masvs_crypto_keystore_biometric_invalidation",
        "masvs_id": "MASVS-CRYPTO-2",
        "mastg_refs": ["MASTG-TEST-0012", "MASTG-TEST-0018"],
        "domain": "MASVS-CRYPTO",
        "platform": "cross_platform",
        "label": "Android Keystore / iOS Secure Enclave Biometric Enrollment Invalidation Audit",
        "cwe_ids": ["CWE-320", "CWE-287"],
        "tools": ["jadx", "semgrep", "mobsfscan"],
        "evidence_requirements": "KeyGenParameterSpec missing setInvalidatedByBiometricEnrollment(true) or excessive setUserAuthenticationValidityDurationSeconds.",
        "remediation": "Enable biometric enrollment invalidation and require per-use cryptographic authentication (validity duration = 0) for high-value keys.",
    },
    {
        "id": "masvs_network_mobile_grpc_graphql_ws",
        "masvs_id": "MASVS-NETWORK-1",
        "mastg_refs": ["MASTG-TEST-0024", "MASTG-TEST-0065"],
        "domain": "MASVS-NETWORK",
        "platform": "cross_platform",
        "label": "Mobile gRPC, WebSocket (ws://) & GraphQL Backend Transport Security Audit",
        "cwe_ids": ["CWE-319", "CWE-287"],
        "tools": ["apkleaks", "jadx", "tlsx", "sslyze"],
        "evidence_requirements": "Cleartext ws:// / plaintext gRPC channels (`usePlaintext()`) or unauthenticated GraphQL queries embedded in mobile clients.",
        "remediation": "Enforce TLS (wss://, gRPC TLS) with certificate validation, disable production GraphQL introspection, and enforce per-field auth.",
    },
    {
        "id": "masvs_code_aab_split_apk_consistency",
        "masvs_id": "MASVS-CODE-1",
        "mastg_refs": ["MASTG-TEST-0038", "MASTG-TEST-0040"],
        "domain": "MASVS-CODE",
        "platform": "android",
        "label": "Android App Bundle (.aab) Split Module & Manifest Hardening Audit",
        "cwe_ids": ["CWE-345", "CWE-489"],
        "tools": ["bundletool", "aapt2", "apksigner", "apkid"],
        "evidence_requirements": "bundletool dump manifest / config showing debuggable feature modules, exposed components, or weak ABI hardening across split APKs.",
        "remediation": "Audit every dynamic feature module manifest in .aab bundles via bundletool and enforce uniform release hardening.",
    },
    {
        "id": "masvs_resilience_flutter_methodchannel_tls",
        "masvs_id": "MASVS-PLATFORM-2",
        "mastg_refs": ["MASTG-TEST-0021", "MASTG-TEST-0031"],
        "domain": "MASVS-PLATFORM",
        "platform": "flutter",
        "label": "Flutter MethodChannel Native Bridge & Dart badCertificateCallback Audit",
        "cwe_ids": ["CWE-295", "CWE-20"],
        "tools": ["apktool", "jadx", "rabin2", "gitleaks", "semgrep"],
        "evidence_requirements": "Dart HttpOverrides badCertificateCallback returning true in release or unvalidated MethodChannel native bridge arguments.",
        "remediation": "Remove permissive badCertificateCallback overrides in release builds and strictly validate all MethodChannel parameters on native side.",
    },
    {
        "id": "masvs_resilience_react_native_hermes_storage",
        "masvs_id": "MASVS-STORAGE-1",
        "mastg_refs": ["MASTG-TEST-0001", "MASTG-TEST-0048"],
        "domain": "MASVS-STORAGE",
        "platform": "react_native",
        "label": "React Native AsyncStorage, Hermes Bytecode & JS Source-Map Audit",
        "cwe_ids": ["CWE-312", "CWE-200", "CWE-798"],
        "tools": ["apktool", "apkleaks", "gitleaks", "trufflehog", "semgrep"],
        "evidence_requirements": "Auth tokens stored in unencrypted AsyncStorage, bundled *.map source maps, or hardcoded secrets in index.android.bundle.",
        "remediation": "Store secrets in react-native-keychain / expo-secure-store, strip JS source maps from release builds, and enable Hermes compilation.",
    },
    {
        "id": "masvs_privacy_mobile_sbom_ci_secrets",
        "masvs_id": "MASVS-CODE-3",
        "mastg_refs": ["MASTG-TEST-0012", "MASTG-TEST-0042"],
        "domain": "MASVS-CODE",
        "platform": "cross_platform",
        "label": "Mobile SBOM Generation, Gradle/CocoaPods CVEs & Cloud Config Secret Audit",
        "cwe_ids": ["CWE-1104", "CWE-798"],
        "tools": ["syft", "grype", "trivy", "osv-scanner", "trufflehog", "gitleaks"],
        "evidence_requirements": "SBOM component matching confirmed CVE or leaked signing keystore/CI credential in mobile repository or bundle.",
        "remediation": "Generate CycloneDX/SPDX SBOMs in CI, patch vulnerable mobile SDKs, and keep signing keystores out of source control.",
    },
]

# ---------------------------------------------------------------------------
# 3. Curated High-Impact Mobile CVE & KEV Advisory Dataset (Offline Correlatable)
# ---------------------------------------------------------------------------
MOBILE_CVE_ADVISORIES: list[dict[str, Any]] = [
    {"cve_id": "CVE-2018-1002200", "product": "android-zip-libraries", "platform": "android", "cvss": 7.5, "cwe": "CWE-22", "summary": "Zip Slip arbitrary file overwrite via unvalidated '../' entries in zip/tar extraction libraries used in Android apps/SDKs.", "remediation": "Validate canonical destination path starts with target extraction directory before writing each archive entry."},
    {"cve_id": "CVE-2020-8913", "product": "google-play-core", "platform": "android", "cvss": 8.8, "cwe": "CWE-22", "summary": "Google Play Core Library (<1.7.2) local arbitrary code execution via SplitCompat path traversal when loading dynamic modules.", "remediation": "Upgrade com.google.android.play:core to >=1.7.2 (or modern Play Feature Delivery library)."},
    {"cve_id": "CVE-2023-4863", "product": "libwebp", "platform": "cross_platform", "cvss": 8.8, "cwe": "CWE-787", "summary": "Heap buffer overflow in libwebp Huffman coding affecting Android/iOS native apps, Flutter, Electron, and Chromium WebViews.", "remediation": "Update bundled libwebp >=1.3.2 and rebuild native mobile dependencies."},
    {"cve_id": "CVE-2023-21250", "product": "android-framework", "platform": "android", "cvss": 7.8, "cwe": "CWE-269", "summary": "Android Framework local privilege escalation via unsafe Intent/PendingIntent handling.", "remediation": "Apply Android Security Patch >=2023-07-05 and enforce FLAG_IMMUTABLE on PendingIntents."},
    {"cve_id": "CVE-2024-0044", "product": "android-package-manager", "platform": "android", "cvss": 7.8, "cwe": "CWE-78", "summary": "Android run-as argument injection allowing arbitrary app data sandbox access on unpatched Android 12/13.", "remediation": "Apply Android Security Patch >=2024-03-05 and encrypt sensitive local app files with Keystore."},
    {"cve_id": "CVE-2024-32896", "product": "android-framework", "platform": "android", "cvss": 7.8, "cwe": "CWE-269", "summary": "Android Framework elevation of privilege (CISA KEV) affecting Pixel/AOSP privilege boundaries.", "remediation": "Apply Android Security Patch >=2024-06-05."},
    {"cve_id": "CVE-2024-43093", "product": "android-framework", "platform": "android", "cvss": 7.8, "cwe": "CWE-22", "summary": "Android Framework Unicode path normalization bypass allowing access to protected Android/data & Android/obb directories (CISA KEV).", "remediation": "Apply Android Security Patch >=2024-11-05 and avoid storing sensitive data in external/shared Android/data directories."},
    {"cve_id": "CVE-2023-32409", "product": "apple-webkit", "platform": "ios", "cvss": 8.8, "cwe": "CWE-269", "summary": "Apple WebKit sandbox escape affecting iOS WKWebView and Safari (CISA KEV).", "remediation": "Update iOS >=16.5 and restrict WKWebView navigation strictly to trusted HTTPS origins."},
    {"cve_id": "CVE-2023-41993", "product": "apple-webkit", "platform": "ios", "cvss": 8.8, "cwe": "CWE-119", "summary": "WebKit memory corruption leading to arbitrary code execution via malicious web content in iOS apps using WKWebView (CISA KEV).", "remediation": "Update iOS >=16.7 / 17.0.1 and harden WKWebView content security policies."},
    {"cve_id": "CVE-2024-23222", "product": "apple-webkit", "platform": "ios", "cvss": 8.8, "cwe": "CWE-843", "summary": "WebKit type confusion vulnerability in iOS/iPadOS WKWebView (CISA KEV).", "remediation": "Update iOS >=17.3 and prevent loading untrusted third-party web content inside privileged WKWebViews."},
    {"cve_id": "CVE-2024-44308", "product": "apple-javascriptcore", "platform": "ios", "cvss": 8.8, "cwe": "CWE-119", "summary": "JavaScriptCore arbitrary code execution affecting iOS apps evaluating untrusted JS (CISA KEV).", "remediation": "Update iOS >=18.1.1 / 17.7.2 and avoid evaluating untrusted JS strings."},
    {"cve_id": "CVE-2021-0341", "product": "okhttp", "platform": "android", "cvss": 7.4, "cwe": "CWE-295", "summary": "OkHttp (<4.9.2 / <3.12.13) TLS hostname verification bypass via improper certificate SAN handling in OkHostnameVerifier.", "remediation": "Upgrade com.squareup.okhttp3:okhttp to >=4.9.2."},
    {"cve_id": "CVE-2023-3635", "product": "okio", "platform": "android", "cvss": 7.5, "cwe": "CWE-400", "summary": "Okio (<3.4.0) GzipSource unhandled exception DoS when parsing crafted gzip responses in Android/Kotlin apps.", "remediation": "Upgrade com.squareup.okio:okio to >=3.4.0."},
    {"cve_id": "CVE-2020-26945", "product": "mybatis-android", "platform": "android", "cvss": 8.1, "cwe": "CWE-502", "summary": "Insecure Java deserialization risk in mobile/backend shared serialization utilities.", "remediation": "Disable Java ObjectInputStream deserialization on untrusted data; use JSON/Protobuf schemas."},
    {"cve_id": "CVE-2022-24785", "product": "react-native-moment", "platform": "react_native", "cvss": 7.5, "cwe": "CWE-22", "summary": "Path traversal in Moment.js locale loading bundled in React Native/Cordova mobile apps.", "remediation": "Upgrade moment >=2.29.2 or migrate to Luxon/Day.js."},
    {"cve_id": "CVE-2023-28155", "product": "react-native-request", "platform": "react_native", "cvss": 6.1, "cwe": "CWE-918", "summary": "SSRF / cross-protocol redirect bypass in legacy HTTP libraries bundled in hybrid mobile apps.", "remediation": "Replace deprecated request package with modern fetch/axios and enforce redirect allowlists."},
    {"cve_id": "CVE-2019-0219", "product": "apache-cordova-inappbrowser", "platform": "cross_platform", "cvss": 6.1, "cwe": "CWE-79", "summary": "Apache Cordova InAppBrowser plugin (<3.1.0) arbitrary JavaScript execution in WebView via crafted redirect.", "remediation": "Upgrade cordova-plugin-inappbrowser >=3.1.0 and restrict allowed origins in config.xml."},
    {"cve_id": "CVE-2021-3918", "product": "cordova-json-schema", "platform": "cross_platform", "cvss": 9.8, "cwe": "CWE-1321", "summary": "Prototype pollution in json-schema dependency used in Cordova/React Native JS build & runtime chains.", "remediation": "Upgrade json-schema >=0.4.0 and audit package-lock.json with osv-scanner/trivy."},
    {"cve_id": "CVE-2023-29017", "product": "react-native-vm2", "platform": "react_native", "cvss": 9.8, "cwe": "CWE-94", "summary": "Sandbox escape in JS eval/vm packages sometimes embedded in hybrid mobile tooling.", "remediation": "Remove untrusted JS sandbox execution; use strict declarative parsers."},
    {"cve_id": "CVE-2022-37434", "product": "zlib-mobile-native", "platform": "cross_platform", "cvss": 9.8, "cwe": "CWE-787", "summary": "Heap buffer overflow in zlib (<1.2.12) inflateGetHeader affecting statically linked native mobile .so/iOS libs.", "remediation": "Rebuild native libraries against zlib >=1.2.13."},
    {"cve_id": "CVE-2023-38545", "product": "libcurl-mobile-native", "platform": "cross_platform", "cvss": 9.8, "cwe": "CWE-787", "summary": "SOCKS5 heap buffer overflow in libcurl (7.69.0–8.3.0) statically linked into Android/iOS native SDKs.", "remediation": "Upgrade bundled libcurl to >=8.4.0."},
    {"cve_id": "CVE-2024-3094", "product": "xz-utils-supply-chain", "platform": "cross_platform", "cvss": 10.0, "cwe": "CWE-506", "summary": "Backdoored xz/liblzma 5.6.0–5.6.1 supply-chain compromise check for native mobile build pipelines.", "remediation": "Ensure CI/CD and native SDK build images use clean xz <=5.4.x or verified >=5.6.2."},
    {"cve_id": "CVE-2023-44487", "product": "grpc-mobile-http2", "platform": "cross_platform", "cvss": 7.5, "cwe": "CWE-400", "summary": "HTTP/2 Rapid Reset DoS affecting mobile gRPC/Netty/OkHttp backend gateways.", "remediation": "Patch gRPC/Netty/Envoy servers and enforce HTTP/2 stream reset rate limits."},
    {"cve_id": "CVE-2021-38509", "product": "flutter-webview-android", "platform": "flutter", "cvss": 6.5, "cwe": "CWE-749", "summary": "Insecure WebView/JavaScript bridge or permissive badCertificateCallback patterns in Flutter hybrid plugins.", "remediation": "Enforce strict origin allowlists in webview_flutter and never override badCertificateCallback to return true in release builds."},
]


def _headless_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k not in ("DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY")}
    env["PATH"] = os.pathsep.join([*_EXTRA_MOBILE_PATHS, env.get("PATH", "")])
    return env


def _resolve_mobile_bin(name: str) -> str:
    search_path = os.pathsep.join([*_EXTRA_MOBILE_PATHS, os.environ.get("PATH", "")])
    return shutil.which(name, path=search_path) or ""


_MOBILE_TOOLS_CACHE: dict[str, Any] | None = None
_MOBILE_TOOLS_CACHED_AT: float = 0.0
MOBILE_INVENTORY_CACHE_PATH = STRIX_HOME / "ctf_projects" / "_interactive_shared" / "mobile_tool_inventory.json"


def _probe_single_mobile_tool(item: tuple[str, dict[str, Any]]) -> tuple[str, dict[str, Any]]:
    name, meta = item
    path = _resolve_mobile_bin(name)
    ver = ""
    if path:
        vargs = meta.get("version_args") or []
        if vargs:
            try:
                p = subprocess.run([path, *vargs], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5, env=_headless_env())
                lines = [ln.strip() for ln in (p.stdout or p.stderr or "").splitlines() if ln.strip()]
                ver = lines[0][:120] if lines else "installed"
            except Exception:
                ver = "installed"
        else:
            ver = "installed"
    return name, {
        "name": name,
        "installed": bool(path),
        "path": path,
        "version": ver,
        "category": meta["category"],
        "platforms": list(meta["platforms"]),
        "safe_static": bool(meta["safe_static"]),
        "repo": meta["repo"],
    }


def discover_mobile_tools(*, force_refresh: bool = False, use_cache_max_age_sec: int = 86400) -> dict[str, Any]:
    """Verify installed mobile CLI tools across BOTH Host Kali AND Docker Sandbox with fast TTL/disk cache."""
    global _MOBILE_TOOLS_CACHE, _MOBILE_TOOLS_CACHED_AT
    now = time.monotonic()
    if not force_refresh and _MOBILE_TOOLS_CACHE is not None and (now - _MOBILE_TOOLS_CACHED_AT) < 300.0:
        return _MOBILE_TOOLS_CACHE
    if not force_refresh and MOBILE_INVENTORY_CACHE_PATH.is_file():
        try:
            age = time.time() - MOBILE_INVENTORY_CACHE_PATH.stat().st_mtime
            if age <= use_cache_max_age_sec:
                cached = json.loads(MOBILE_INVENTORY_CACHE_PATH.read_text(encoding="utf-8"))
                if isinstance(cached, dict) and isinstance(cached.get("tools"), dict) and len(cached["tools"]) == len(MOBILE_TOOL_CATALOG) and "sandbox_installed" in (cached.get("summary") or {}):
                    _MOBILE_TOOLS_CACHE = cached
                    _MOBILE_TOOLS_CACHED_AT = now
                    return cached
        except Exception:
            pass

    sb_bins: dict[str, str] = {}
    sb_image = ""
    try:
        from nexus.kali_tool_intelligence import discover_sandbox_tools
        sb = discover_sandbox_tools(force_refresh=force_refresh, use_cache_max_age_sec=use_cache_max_age_sec)
        sb_bins = dict(sb.get("binaries") or {})
        sb_image = str(sb.get("image") or "")
    except Exception:
        pass

    tools: dict[str, dict[str, Any]] = {}
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        for name, rec in pool.map(_probe_single_mobile_tool, MOBILE_TOOL_CATALOG.items()):
            sb_path = sb_bins.get(name, "")
            if not sb_path and name == "radare2":
                sb_path = sb_bins.get("r2", "")
            host_ok = bool(rec["installed"])
            sb_ok = bool(sb_path)
            if host_ok and sb_ok:
                exec_env = "sandbox_and_host"
            elif sb_ok:
                exec_env = "sandbox_only"
            elif host_ok:
                exec_env = "host_only"
            else:
                exec_env = "missing"
            rec["sandbox_installed"] = sb_ok
            rec["sandbox_path"] = sb_path
            rec["execution_environment"] = exec_env
            tools[name] = rec
    installed = sum(1 for v in tools.values() if v["installed"])
    sb_installed = sum(1 for v in tools.values() if v.get("sandbox_installed"))
    result = {
        "discovered_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
        "summary": {
            "total_cataloged": len(tools),
            "installed": installed,
            "missing": len(tools) - installed,
            "sandbox_image": sb_image,
            "sandbox_installed": sb_installed,
            "sandbox_missing": len(tools) - sb_installed,
            "installed_names": sorted(k for k, v in tools.items() if v["installed"]),
            "missing_names": sorted(k for k, v in tools.items() if not v["installed"]),
            "sandbox_installed_names": sorted(k for k, v in tools.items() if v.get("sandbox_installed")),
            "sandbox_missing_names": sorted(k for k, v in tools.items() if not v.get("sandbox_installed")),
        },
        "tools": tools,
    }
    _MOBILE_TOOLS_CACHE = result
    _MOBILE_TOOLS_CACHED_AT = now
    try:
        MOBILE_INVENTORY_CACHE_PATH.parent.mkdir(parents=True, exist_ok=True)
        MOBILE_INVENTORY_CACHE_PATH.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    except Exception:
        pass
    return result


def _git_head(repo_dir: Path) -> str:
    try:
        r = subprocess.run(["git", "-C", str(repo_dir), "rev-parse", "HEAD"], capture_output=True, text=True, timeout=5)
        return r.stdout.strip() if r.returncode == 0 else ""
    except Exception:
        return ""


def build_mobile_security_kb() -> dict[str, Any]:
    """
    Build `$STRIX_CTF_HOME/external_knowledge/mobile_security_kb.db` (SQLite FTS5)
    from cloned OWASP MASVS v2.1 + OWASP MASTG + 24 structured methodologies + 24 Mobile CVEs,
    and seed Mobile CVEs into `knowledge/cve_cache.db` for `strix_cve_lookup`.
    """
    MOBILE_KB_PATH.parent.mkdir(parents=True, exist_ok=True)
    tmp_db = MOBILE_KB_PATH.with_suffix(".db.tmp")
    if tmp_db.exists():
        tmp_db.unlink()

    con = sqlite3.connect(str(tmp_db))
    cur = con.cursor()
    cur.executescript("""
        CREATE TABLE mobile_records (
            record_id TEXT PRIMARY KEY,
            external_id TEXT,
            kind TEXT,
            source_repository TEXT,
            source_commit TEXT,
            source_file TEXT,
            platform TEXT,
            masvs_domain TEXT,
            title TEXT,
            cwe_ids TEXT,
            tools TEXT,
            summary TEXT,
            body TEXT,
            license TEXT
        );
        CREATE VIRTUAL TABLE mobile_fts USING fts5(
            record_id, external_id, kind, platform, masvs_domain, title, cwe_ids, tools, summary, body
        );
        CREATE TABLE kb_meta (k TEXT PRIMARY KEY, v TEXT);
    """)

    cwe_re = re.compile(r"\bCWE-\d{1,4}\b", re.I)
    masvs_re = re.compile(r"\bMASVS-[A-Z]+-\d+\b")
    mastg_re = re.compile(r"\bMASTG-(?:TEST|TECH|KNOW|DEMO|BEST|TOOL|APP)-\d+\b")
    domain_re = re.compile(r"\bMASVS-(STORAGE|CRYPTO|AUTH|NETWORK|PLATFORM|CODE|RESILIENCE|PRIVACY)\b")

    records: list[tuple[Any, ...]] = []
    seen_ids: set[str] = set()

    def add_rec(rec_id: str, ext_id: str, kind: str, repo: str, commit: str, sfile: str,
                plat: str, domain: str, title: str, cwes: str, tools: str, summary: str, body: str, lic: str) -> None:
        if rec_id in seen_ids:
            return
        seen_ids.add(rec_id)
        records.append((rec_id, ext_id, kind, repo, commit, sfile, plat, domain, title[:240], cwes, tools, summary[:600], body[:12000], lic))

    # A. Index cloned OWASP MASVS + OWASP MASTG markdown docs
    for folder, repo_url, default_kind in (
        ("owasp-masvs", "https://github.com/OWASP/masvs", "owasp_masvs"),
        ("owasp-mastg", "https://github.com/OWASP/mastg", "owasp_mastg"),
    ):
        rdir = MOBILE_SOURCES_DIR / folder
        if not rdir.exists():
            continue
        commit = _git_head(rdir)
        for md in sorted(rdir.rglob("*.md")):
            rel = str(md.relative_to(rdir))
            if rel in ("CHANGELOG.md", "CODE_OF_CONDUCT.md", "CONTRIBUTING.md", "README.md"):
                continue
            try:
                txt = md.read_text(encoding="utf-8", errors="ignore")
            except Exception:
                continue
            if len(txt.strip()) < 60:
                continue
            # Extract title from YAML frontmatter or first H1
            title = md.stem
            m_t = re.search(r"^title:\s*['\"]?(.+?)['\"]?\s*$", txt[:1500], re.M)
            if m_t:
                title = m_t.group(1).strip()
            else:
                m_h = re.search(r"^#\s+(.+)$", txt[:1500], re.M)
                if m_h:
                    title = m_h.group(1).strip()

            ext_ids = sorted(set(mastg_re.findall(rel + " " + txt[:1200]) + masvs_re.findall(rel + " " + txt[:1200])))
            ext_id = ext_ids[0] if ext_ids else md.stem
            dom_m = domain_re.search(rel + " " + txt[:2000])
            dom = f"MASVS-{dom_m.group(1)}" if dom_m else "MASVS-GENERAL"
            low = (rel + " " + txt[:1500]).lower()
            if "android" in low and "ios" not in low:
                plat = "android"
            elif "ios" in low and "android" not in low:
                plat = "ios"
            else:
                plat = "cross_platform"
            cwes = ", ".join(sorted({m.group(0).upper() for m in cwe_re.finditer(txt)})[:8])
            kind = default_kind
            if "tests/" in rel:
                kind = "owasp_mastg_test"
            elif "techniques/" in rel:
                kind = "owasp_mastg_technique"
            elif "controls/" in rel:
                kind = "owasp_masvs_control"
            elif "demos/" in rel:
                kind = "owasp_mastg_demo"
            clean_sum = re.sub(r"^---.*?---\s*", "", txt, count=1, flags=re.S)
            clean_sum = re.sub(r"\s+", " ", clean_sum).strip()[:500]
            add_rec(
                f"{folder}:{rel}", ext_id, kind, repo_url, commit, rel,
                plat, dom, title, cwes, "", clean_sum, txt, "CC-BY-SA-4.0",
            )

    # B. Index 24 structured OWASP MASVS methodologies
    for m in MOBILE_MASVS_METHODOLOGIES:
        body = (
            f"Methodology: {m['label']}\nMASVS: {m['masvs_id']}\nMASTG: {', '.join(m['mastg_refs'])}\n"
            f"Platform: {m['platform']}\nTools: {', '.join(m['tools'])}\n"
            f"Evidence: {m['evidence_requirements']}\nRemediation: {m['remediation']}"
        )
        add_rec(
            f"methodology:{m['id']}", m["masvs_id"], "mobile_methodology",
            "https://github.com/OWASP/masvs", "local-v2.1", m["id"],
            m["platform"], m["domain"], m["label"], ", ".join(m["cwe_ids"]),
            ", ".join(m["tools"]), m["evidence_requirements"], body, "CC-BY-SA-4.0",
        )

    # C. Index 24 authoritative Mobile CVEs
    for c in MOBILE_CVE_ADVISORIES:
        body = f"{c['cve_id']} ({c['product']}, {c['platform']}, CVSS {c['cvss']}, {c['cwe']}): {c['summary']} Remediation: {c['remediation']}"
        add_rec(
            f"cve:{c['cve_id']}", c["cve_id"], "mobile_cve",
            "https://nvd.nist.gov", "curated-2026", c["cve_id"],
            c["platform"], "MASVS-CODE", f"{c['cve_id']} — {c['product']}", c["cwe"],
            "trivy, osv-scanner, jadx", c["summary"], body, "Public-Domain",
        )

    cur.executemany(
        "INSERT INTO mobile_records VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        records,
    )
    cur.executemany(
        "INSERT INTO mobile_fts VALUES (?,?,?,?,?,?,?,?,?,?)",
        [(r[0], r[1], r[2], r[6], r[7], r[8], r[9], r[10], r[11], r[12]) for r in records],
    )
    now_iso = _dt.datetime.now(_dt.timezone.utc).isoformat()
    cur.executemany("INSERT INTO kb_meta VALUES (?,?)", [("built_at", now_iso), ("total_records", str(len(records)))])
    con.commit()
    con.close()
    tmp_db.replace(MOBILE_KB_PATH)

    # D. Seed Mobile CVEs into knowledge/cve_cache.db (non-destructive UPSERT matching exact schema)
    cve_seeded = 0
    if CVE_CACHE_DB.exists():
        try:
            ccon = sqlite3.connect(str(CVE_CACHE_DB))
            cols = [r[1] for r in ccon.execute("PRAGMA table_info(cve_advisory_cache)")]
            if "cache_key" in cols and "payload_json" in cols and "source" in cols:
                now_ts = _dt.datetime.now(_dt.timezone.utc).timestamp()
                for c in MOBILE_CVE_ADVISORIES:
                    key = f"mobile:{c['product'].lower()}:{c['cve_id']}"
                    payload = json.dumps({
                        "source": "STRIX_MOBILE_CVE_CATALOG",
                        "product": c["product"],
                        "version": "all",
                        "items": [{
                            "cve_id": c["cve_id"],
                            "source": "STRIX_MOBILE_CVE_CATALOG",
                            "product": c["product"],
                            "platform": c["platform"],
                            "cvss_score": c["cvss"],
                            "cvss_version": "3.1",
                            "cwe": [c["cwe"]],
                            "summary": c["summary"],
                            "remediation": c["remediation"],
                        }],
                        "cached_at": now_iso,
                    })
                    ccon.execute(
                        "INSERT OR REPLACE INTO cve_advisory_cache "
                        "(cache_key, source, product, version, payload_json, fetched_at, updated_at) "
                        "VALUES (?,?,?,?,?,?,?)",
                        (key, "strix_mobile_cve", c["product"], "all", payload, now_ts, now_iso),
                    )
                    cve_seeded += 1
                ccon.commit()
            ccon.close()
        except Exception:
            pass

    return {
        "ok": True,
        "db_path": str(MOBILE_KB_PATH),
        "total_records": len(records),
        "masvs_methodologies": len(MOBILE_MASVS_METHODOLOGIES),
        "mobile_cves": len(MOBILE_CVE_ADVISORIES),
        "cve_cache_seeded": cve_seeded,
        "built_at": now_iso,
    }


def search_mobile_kb(query: str, *, platform: str = "", domain: str = "", limit: int = 8) -> list[dict[str, Any]]:
    if not MOBILE_KB_PATH.exists():
        return []
    con = sqlite3.connect(f"file:{MOBILE_KB_PATH}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    try:
        tokens = [re.sub(r"[^a-zA-Z0-9_\-]", "", t) for t in query.split() if len(t) >= 2][:6]
        fts_q = " OR ".join(f'"{t}"' for t in tokens) if tokens else ""
        sql = (
            "SELECT r.record_id, r.external_id, r.kind, r.source_repository, r.source_file, "
            "r.platform, r.masvs_domain, r.title, r.cwe_ids, r.tools, r.summary, r.license "
            "FROM mobile_records r "
        )
        params: list[Any] = []
        where: list[str] = []
        if fts_q:
            sql += "JOIN mobile_fts f ON f.record_id = r.record_id "
            where.append("mobile_fts MATCH ?")
            params.append(fts_q)
        if platform:
            where.append("(r.platform = ? OR r.platform = 'cross_platform')")
            params.append(platform.lower())
        if domain:
            where.append("lower(r.masvs_domain) LIKE ?")
            params.append(f"%{domain.lower()}%")
        if where:
            sql += "WHERE " + " AND ".join(where) + " "
        sql += "LIMIT ?"
        params.append(max(1, min(limit, 30)))
        return [dict(row) for row in con.execute(sql, params).fetchall()]
    except Exception:
        return []
    finally:
        con.close()


def lookup_mobile_id(external_id: str) -> dict[str, Any] | None:
    if not MOBILE_KB_PATH.exists():
        return None
    con = sqlite3.connect(f"file:{MOBILE_KB_PATH}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    try:
        row = con.execute(
            "SELECT * FROM mobile_records WHERE upper(external_id) = upper(?) LIMIT 1",
            (external_id.strip(),),
        ).fetchone()
        return dict(row) if row else None
    finally:
        con.close()


def audit_mobile_artifact_static(artifact_path: str) -> dict[str, Any]:
    """
    Safe, read-only static mobile artifact auditor for `.apk`, `.dex`, `.ipa`, `.plist`, or mobile source dir.
    Zero GUI launches; bounded subprocess timeouts; redacts sensitive token values in previews.
    """
    p = Path(artifact_path).expanduser().resolve()
    if not p.exists():
        return {"ok": False, "error": f"not_found:{p}"}
    env = _headless_env()
    report: dict[str, Any] = {
        "ok": True,
        "target": str(p),
        "artifact_type": "unknown",
        "tools_executed": [],
        "findings": [],
        "metadata": {},
    }

    suffix = p.suffix.lower()
    if suffix == ".plist" and p.is_file():
        report["artifact_type"] = "ios_plist"
        try:
            with open(p, "rb") as f:
                raw_pl = f.read()
            try:
                pl = plistlib.loads(raw_pl)
            except Exception:
                xs = raw_pl.find(b"<?xml")
                if xs < 0:
                    xs = raw_pl.find(b"<plist")
                xe = raw_pl.rfind(b"</plist>")
                if xs >= 0 and xe > xs:
                    pl = plistlib.loads(raw_pl[xs:xe + len(b"</plist>")])
                else:
                    raise
        except Exception as exc:
            return {"ok": False, "target": str(p), "artifact_type": "ios_plist", "error": f"invalid_plist:{exc}", "findings": [], "metadata": {}}
        report["metadata"]["keys"] = sorted(pl.keys()) if isinstance(pl, dict) else []
        report["tools_executed"].append("python3:plistlib")
        if isinstance(pl, dict):
            ats = pl.get("NSAppTransportSecurity") or {}
            if isinstance(ats, dict) and ats.get("NSAllowsArbitraryLoads") is True:
                report["findings"].append({
                    "id": "IOS-ATS-01",
                    "masvs_id": "MASVS-NETWORK-1",
                    "cwe": "CWE-319",
                    "severity": "HIGH",
                    "title": "iOS App Transport Security disabled (NSAllowsArbitraryLoads=true)",
                })
            if pl.get("CFBundleURLTypes"):
                report["metadata"]["url_schemes"] = pl.get("CFBundleURLTypes")

    elif suffix == ".ipa" and p.is_file():
        report["artifact_type"] = "ios_ipa"
        report["tools_executed"].append("python3:zipfile+plistlib")
        if not zipfile.is_zipfile(p):
            return {"ok": False, "target": str(p), "artifact_type": "ios_ipa", "error": f"invalid_ipa_archive:{p.name}", "findings": [], "metadata": {}}
        try:
            with zipfile.ZipFile(p, "r") as zf:
                names = zf.namelist()
                report["metadata"]["member_count"] = len(names)
                for nm in names:
                    if nm.endswith(".app/Info.plist") and zf.getinfo(nm).file_size <= 10 * 1024 * 1024:
                        try:
                            pl = plistlib.loads(zf.read(nm))
                        except Exception:
                            pl = {}
                        if isinstance(pl, dict):
                            ats = pl.get("NSAppTransportSecurity") or {}
                            if isinstance(ats, dict) and ats.get("NSAllowsArbitraryLoads") is True:
                                report["findings"].append({
                                    "id": "IOS-ATS-01",
                                    "masvs_id": "MASVS-NETWORK-1",
                                    "cwe": "CWE-319",
                                    "severity": "HIGH",
                                    "title": "iOS IPA disables App Transport Security (NSAllowsArbitraryLoads=true)",
                                })
                            report["metadata"]["bundle_id"] = pl.get("CFBundleIdentifier", "")
                    elif nm.endswith("/embedded.mobileprovision") or nm.lower().endswith("/entitlements.plist"):
                        if zf.getinfo(nm).file_size <= 10 * 1024 * 1024:
                            raw_e = zf.read(nm)
                            xs = raw_e.find(b"<?xml")
                            if xs < 0:
                                xs = raw_e.find(b"<plist")
                            xe = raw_e.rfind(b"</plist>")
                            try:
                                epl = plistlib.loads(raw_e[xs:xe + len(b"</plist>")] if (xs >= 0 and xe > xs) else raw_e)
                            except Exception:
                                epl = {}
                            ents = epl.get("Entitlements") if isinstance(epl, dict) and isinstance(epl.get("Entitlements"), dict) else (epl if isinstance(epl, dict) else {})
                            if ents.get("get-task-allow") is True or ents.get("com.apple.security.get-task-allow") is True:
                                report["findings"].append({
                                    "id": "IOS-DEBUG-01",
                                    "masvs_id": "MASVS-RESILIENCE-1",
                                    "cwe": "CWE-489",
                                    "severity": "HIGH",
                                    "title": f"iOS IPA has get-task-allow=true ({nm})",
                                })
        except Exception as exc:
            return {"ok": False, "target": str(p), "artifact_type": "ios_ipa", "error": f"corrupt_ipa_archive:{exc}", "findings": [], "metadata": {}}

    elif suffix in (".apk", ".dex") and p.is_file():
        report["artifact_type"] = "android_apk" if suffix == ".apk" else "android_dex"
        if suffix == ".apk":
            if not zipfile.is_zipfile(p):
                return {"ok": False, "target": str(p), "artifact_type": "android_apk", "error": f"invalid_apk_archive:{p.name}", "findings": [], "metadata": {}}
            # Detect cross-platform frameworks & manifest security flags from zip entries
            try:
                with zipfile.ZipFile(p, "r") as zf:
                    names = zf.namelist()
                    report["metadata"]["member_count"] = len(names)
                    frameworks = []
                    if any("libflutter.so" in n or "libapp.so" in n for n in names):
                        frameworks.append("Flutter")
                    if any("index.android.bundle" in n or "libhermes.so" in n for n in names):
                        frameworks.append("React Native")
                    if any("assets/www/" in n for n in names):
                        frameworks.append("Cordova/Capacitor")
                    report["metadata"]["detected_frameworks"] = frameworks or ["Native Android"]
                    if "AndroidManifest.xml" in names and zf.getinfo("AndroidManifest.xml").file_size <= 25 * 1024 * 1024:
                        raw_m = zf.read("AndroidManifest.xml")
                        mtxt = raw_m.decode("utf-8", errors="ignore") if raw_m.lstrip().startswith(b"<") else ""
                        if not mtxt:
                            aapt2_b = _resolve_mobile_bin("aapt2")
                            if aapt2_b:
                                r_x = subprocess.run([aapt2_b, "dump", "xmltree", str(p), "--file", "AndroidManifest.xml"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10, env=env)
                                if r_x.returncode == 0:
                                    mtxt = r_x.stdout or ""
                        if mtxt:
                            for attr, fid_k, sev_k, cwe_k, masvs_k in (
                                ("debuggable", "AND-DEBUG-01", "HIGH", "CWE-489", "MASVS-RESILIENCE-1"),
                                ("allowBackup", "AND-BACKUP-01", "MEDIUM", "CWE-532", "MASVS-STORAGE-2"),
                                ("usesCleartextTraffic", "AND-CLEARTEXT-01", "HIGH", "CWE-319", "MASVS-NETWORK-1"),
                            ):
                                if re.search(rf"(?:android:)?{attr}(?:\(0x[0-9a-fA-F]+\))?\s*=\s*(?:[\"']true[\"']|\(type\s+0x12\)0x(?:ffffffff|0*1)\b|true\b)", mtxt, re.I):
                                    report["findings"].append({"id": fid_k, "masvs_id": masvs_k, "cwe": cwe_k, "severity": sev_k, "title": f"Android manifest enables android:{attr}=true"})
            except Exception as exc:
                return {"ok": False, "target": str(p), "artifact_type": "android_apk", "error": f"corrupt_apk_archive:{exc}", "findings": [], "metadata": {}}

            # Run independent static APK analyzers in parallel for ~2.5-3x faster execution
            def _run_apksigner() -> tuple[str, dict[str, Any]]:
                as_bin = _resolve_mobile_bin("apksigner")
                if not as_bin:
                    return "", {}
                r = subprocess.run([as_bin, "verify", "--verbose", str(p)], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=12, env=env)
                return "apksigner", {"apksigner_verified": (r.returncode == 0)}

            def _run_apkid() -> tuple[str, dict[str, Any]]:
                aid_bin = _resolve_mobile_bin("apkid")
                if not aid_bin:
                    return "", {}
                r = subprocess.run([aid_bin, "-j", str(p)], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=15, env=env)
                meta_d: dict[str, Any] = {}
                if r.returncode == 0 and r.stdout.strip():
                    try:
                        aid_json = json.loads(r.stdout)
                        meta_d["apkid_files"] = len(aid_json.get("files") or [])
                    except Exception:
                        pass
                return "apkid", meta_d

            def _run_apkleaks() -> tuple[str, dict[str, Any]]:
                al_bin = _resolve_mobile_bin("apkleaks")
                if not al_bin:
                    return "", {}
                meta_d: dict[str, Any] = {}
                with tempfile.NamedTemporaryFile(suffix=".json", delete=False) as tf:
                    out_f = tf.name
                try:
                    subprocess.run([al_bin, "-f", str(p), "-o", out_f, "--json"], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=25, env=env)
                    if Path(out_f).exists() and Path(out_f).stat().st_size > 2:
                        al_data = json.loads(Path(out_f).read_text(encoding="utf-8", errors="ignore"))
                        meta_d["apkleaks_categories"] = list(al_data.keys()) if isinstance(al_data, dict) else len(al_data)
                except Exception:
                    pass
                finally:
                    Path(out_f).unlink(missing_ok=True)
                return "apkleaks", meta_d

            def _run_apktool() -> tuple[str, dict[str, Any]]:
                ak_bin = _resolve_mobile_bin("apktool")
                if not ak_bin:
                    return "", {}
                with tempfile.TemporaryDirectory(prefix="strix_mob_ak_") as td:
                    r = subprocess.run([ak_bin, "d", "-f", "-o", td, str(p)], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=25, env=env)
                    return "apktool", {"apktool_ok": (r.returncode == 0), "smali_files": len(list(Path(td).rglob("*.smali")))}

            def _run_jadx() -> tuple[str, dict[str, Any]]:
                jx_bin = _resolve_mobile_bin("jadx")
                if not jx_bin:
                    return "", {}
                with tempfile.TemporaryDirectory(prefix="strix_mob_jx_") as td:
                    r = subprocess.run([jx_bin, "-d", td, str(p)], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=25, env=env)
                    return "jadx", {"jadx_ok": (r.returncode == 0), "java_files": len(list(Path(td).rglob("*.java")))}

            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
                futs = [pool.submit(fn) for fn in (_run_apksigner, _run_apkid, _run_apkleaks, _run_apktool, _run_jadx)]
                for fut in futs:
                    try:
                        tname, tmeta = fut.result(timeout=30)
                        if tname:
                            report["tools_executed"].append(tname)
                            report["metadata"].update(tmeta)
                    except Exception:
                        pass
        else:
            # Standalone .dex -> jadx
            jx_bin = _resolve_mobile_bin("jadx")
            if jx_bin:
                with tempfile.TemporaryDirectory(prefix="strix_mob_jx_") as td:
                    r = subprocess.run([jx_bin, "-d", td, str(p)], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=25, env=env)
                    report["tools_executed"].append("jadx")
                    report["metadata"]["jadx_ok"] = (r.returncode == 0)
                    report["metadata"]["java_files"] = len(list(Path(td).rglob("*.java")))

    elif p.is_dir():
        report["artifact_type"] = "mobile_source_directory"
        ms_bin = _resolve_mobile_bin("mobsfscan")
        if ms_bin:
            r = subprocess.run([ms_bin, "--json", str(p)], stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30, env=env)
            report["tools_executed"].append("mobsfscan")
            try:
                ms_json = json.loads(r.stdout) if r.stdout.strip() else {}
                res_map = ms_json.get("results") or {}
                report["metadata"]["mobsfscan_rule_hits"] = len(res_map)
                for rule_id, meta in list(res_map.items())[:25]:
                    m_info = meta.get("metadata") or {}
                    report["findings"].append({
                        "id": rule_id,
                        "masvs_id": m_info.get("masvs", ""),
                        "cwe": m_info.get("cwe", ""),
                        "severity": m_info.get("severity", "INFO"),
                        "title": m_info.get("description", rule_id)[:180],
                    })
            except Exception:
                pass

    return report


if __name__ == "__main__":
    print(json.dumps(build_mobile_security_kb(), indent=2))
    print(json.dumps(discover_mobile_tools()["summary"], indent=2))
