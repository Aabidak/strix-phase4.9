---
name: mobile-flutter-react-native-and-sdk-cve-audit
description: Defensive security auditing for Flutter (Dart/libapp.so), React Native (Hermes/index.android.bundle), Cordova/Capacitor hybrid apps, and mobile third-party SDK CVE correlation.
domain: appsec
category: mobile_security
standards:
  - OWASP MASVS v2.1
  - OWASP MASTG
  - CWE-798
  - CWE-295
  - CWE-1104
tools:
  - jadx
  - apktool
  - radare2
  - rabin2
  - semgrep
  - gitleaks
  - trivy
  - osv-scanner
  - strings
---

# Cross-Platform Mobile (Flutter / React Native / Hybrid) & SDK CVE Audit

## Objective
Identify cross-platform framework artifacts inside Android/iOS packages, audit exposed JS/Dart bundles and native bridges, and correlate third-party mobile SDK vulnerabilities.

## 1. Framework Fingerprinting
- **Flutter:** Presence of `lib/*/libflutter.so` and `lib/*/libapp.so` (Dart AOT snapshot) + `assets/flutter_assets/`.
- **React Native:** Presence of `assets/index.android.bundle`, `main.jsbundle`, or `lib/*/libhermes.so` / `libreactnativejni.so`.
- **Cordova / Capacitor / Ionic:** Presence of `assets/www/`, `config.xml`, or `capacitor.config.json`.
- **Xamarin / .NET MAUI:** Presence of `assemblies/*.dll` or `libmonodroid.so`.

## 2. Framework-Specific Defensive Checks
1. **Flutter (`libapp.so` & `flutter_assets/`):**
   - Scan `flutter_assets/` and `libapp.so` strings for hardcoded Firebase/Supabase/API keys, internal endpoints, and bundled `.env` files (`CWE-798`).
   - Audit platform channels (`MethodChannel`) in Java/Kotlin/Swift host code for missing input validation and insecure TLS (`SecurityContext` / `badCertificateCallback` returning `true`, `CWE-295`).
2. **React Native (`index.android.bundle` / Hermes):**
   - Audit bundled JS / source maps for hardcoded secrets, insecure `AsyncStorage` token storage (should use `react-native-keychain` / `expo-secure-store`), and exposed deep-link handlers.
   - Audit `package-lock.json` / `yarn.lock` with `trivy` and `osv-scanner`.
3. **Cordova / Capacitor:**
   - Audit `config.xml` `<access origin="*" />`, `<allow-navigation href="*" />`, and exposed native plugins bridging WebView JS to filesystem/exec APIs (`CWE-749`).

## 3. High-Risk Mobile SDK & Runtime CVE Correlation
Always correlate exact detected SDK/library versions (never guess!) against local `cve_cache.db` / `mobile_security_kb.db` / `osv-scanner`:
- Android WebView / Chromium & JavaScriptInterface (`CWE-749`)
- Zip Slip / Path Traversal in APK/archive extractors (`CVE-2018-1002200`, `CWE-22`)
- OkHttp / Retrofit / Apache Cordova / React Native / Firebase SDK / SQLite / OpenSSL / BoringSSL / LibWebP (`CVE-2023-4863`) / Android Binder & Framework CVEs.
