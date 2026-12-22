---
name: mobile-android-static-and-ipc-audit
description: Defensive static analysis, OWASP MASVS v2.1 / MASTG checklist, AndroidManifest/IPC component audit, secret detection, and signature/hardening verification for authorized Android APK/AAB/source reviews.
domain: appsec
category: mobile_security
standards:
  - OWASP MASVS v2.1
  - OWASP MASTG
  - CWE-926
  - CWE-927
  - CWE-749
  - CWE-312
  - CWE-798
tools:
  - jadx
  - apktool
  - aapt2
  - apksigner
  - smali
  - baksmali
  - d2j-dex2jar
  - quark
  - apkleaks
  - androguard
  - semgrep
  - gitleaks
  - yara
---

# Mobile Android Static, Manifest & IPC Security Audit

## Objective
Perform a structured, evidence-backed OWASP MASVS v2.1 / MASTG defensive security audit of an authorized Android application (`.apk`, `.aab`, `.dex`, or Java/Kotlin source tree).

## 1. Packaging, Signing & Hardening Verification (`MASVS-CODE`, `MASVS-RESILIENCE`)
1. Verify APK signature scheme (`v1`/`v2`/`v3`/`v4`) and certificate strength via `apksigner verify --verbose --print-certs <app.apk>`.
2. Inspect `AndroidManifest.xml` (decoded via `apktool d` or `aapt2 dump xmltree`) for:
   - `android:debuggable="true"` (`CWE-489`, `MASTG-TEST-0039`)
   - `android:allowBackup="true"` without `fullBackupContent` / `dataExtractionRules` (`CWE-530`, `MASTG-TEST-0009`)
   - `android:usesCleartextTraffic="true"` or weak `network_security_config.xml` (`CWE-319`, `MASTG-TEST-0024`)
   - Over-privileged dangerous permissions & missing `targetSdkVersion` hardening.

## 2. Exported IPC & Deep-Link Attack Surface (`MASVS-PLATFORM`)
1. Enumerate every `Activity`, `Service`, `BroadcastReceiver`, and `ContentProvider` with `android:exported="true"` or implicit `<intent-filter>` without custom `android:permission` (`CWE-926`, `CWE-927`).
2. Audit `ContentProvider` URIs for SQL injection (`rawQuery`), path traversal (`openFile` without canonical path prefix check), and missing `grantUriPermissions` bounds (`CWE-22`, `CWE-89`).
3. Audit App Links / custom URL schemes (`intent://`, `myapp://`) for unvalidated redirect targets, WebView URL injection, and token leakage via implicit intents.

## 3. WebView, Storage & Crypto Hygiene (`MASVS-STORAGE`, `MASVS-CRYPTO`, `MASVS-PLATFORM`)
1. Decompile DEX bytecode via `jadx` and audit with `semgrep` + `apkleaks` + `quark`:
   - `WebView`: `setJavaScriptEnabled(true)` paired with `addJavascriptInterface` (`CWE-749`), `setAllowFileAccessFromFileURLs(true)`, `setAllowUniversalAccessFromFileURLs(true)`, or permissive `onReceivedSslError` calling `handler.proceed()` (`CWE-295`).
   - Storage: Sensitive PII/tokens written to `SharedPreferences` (unencrypted instead of `EncryptedSharedPreferences`/Android Keystore), external storage, SQLite without SQLCipher, or `Log.d`/`Log.v` (`CWE-312`, `CWE-532`).
   - Cryptography: Hardcoded keys/IVs (`CWE-798`), ECB mode (`AES/ECB`), static salts, `Random` instead of `SecureRandom`, MD5/SHA1 for passwords (`CWE-327`, `CWE-328`).

## 4. Secrets, Endpoints & Behavioral Bytecode Audit
1. Run `apkleaks` and `gitleaks` against decoded APK resources (`res/values/strings.xml`, `assets/`, `google-services.json`) to detect exposed Firebase URLs, cloud keys, OAuth client secrets, and internal staging endpoints.
2. Run `quark` (Quark-Engine) for behavioral API-sequence anomalies and `osv-scanner` / `trivy` on Gradle lockfiles (`gradle.lockfile`, `build.gradle`) to correlate vulnerable Android SDK CVEs.

## Verification & Reporting Rules
- Cite exact decompiled class/method, `AndroidManifest.xml` line, CWE ID, and OWASP MASVS/MASTG test ID for every finding.
- Separate confirmed code-level weaknesses from informational posture observations; redact any discovered credentials before reporting.
