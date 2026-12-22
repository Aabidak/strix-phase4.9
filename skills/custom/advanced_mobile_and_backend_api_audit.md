---
name: advanced_mobile_and_backend_api_audit
description: Defensive security audit for mobile apps (Android/iOS) and mobile backend APIs covering MASVS/MASTG controls, deep links, storage hygiene, certificate pinning, and API hardening
---

# Advanced Mobile App & Backend API Security Audit (OWASP MASVS)

Audit Android/iOS client codebases and their supporting mobile backend APIs against OWASP MASVS security controls.

## 1. Client-Side Storage & Secret Hygiene (MASVS-STORAGE)
- Confirm access tokens, refresh tokens, and sensitive user data are stored exclusively in OS-backed secure enclaves (**Android Keystore / EncryptedSharedPreferences**, **iOS Keychain** with appropriate `kSecAttrAccessible` attributes) — never in plaintext `SharedPreferences`, `UserDefaults`, SQLite, external storage, or system logs.
- Audit mobile source/config (`AndroidManifest.xml`, `Info.plist`, `strings.xml`, `google-services.json`, Gradle configs) for hardcoded third-party private secrets or debug flags (`android:debuggable="true"`, `android:allowBackup="true"`).

## 2. IPC, Deep Links & WebView Boundaries (MASVS-PLATFORM)
- Audit exported Android components (`Activity`, `Service`, `BroadcastReceiver`, `ContentProvider` with `android:exported="true"`) for missing permissions and unvalidated `Intent` data.
- Verify Universal Links / App Links (`assetlinks.json`, `apple-app-site-association`) and custom URL schemes strictly validate hosts, paths, and parameters.
- Audit WebViews for overly permissive settings (`setJavaScriptEnabled`, `setAllowFileAccess`, `setAllowUniversalAccessFromFileURLs`, exposed `@JavascriptInterface` bridges).

## 3. Transport & Backend API Controls (MASVS-NETWORK / API)
- Verify cleartext HTTP is disabled (`usesCleartextTraffic="false"`, App Transport Security enabled without broad exceptions).
- Ensure all authorization, subscription/entitlement checks, and rate limits are enforced strictly on the backend server — never rely on client-side checks or obfuscation alone.
