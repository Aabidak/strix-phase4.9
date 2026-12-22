---
name: mobile_app_owasp_masvs_audit
description: OWASP MASVS / MASTG defensive security audit for Android and iOS mobile apps covering secure storage, IPC/deep links, TLS/ATS, biometrics, and mobile API parity
---

# Mobile App Security Audit (OWASP MASVS)

Assess Android (APK/AAB) and iOS (IPA) applications and their backend APIs against OWASP Mobile Application Security Verification Standard (MASVS) controls.

## 1. Data Storage & Platform Interaction (MASVS-STORAGE / PLATFORM)
- Verify sensitive tokens, keys, and PII are stored exclusively in Android Keystore / EncryptedSharedPreferences or iOS Keychain (with appropriate `kSecAttrAccessible*` flags) — never in plaintext `SharedPreferences`, SQLite, logs, clipboard, or cloud backups (`android:allowBackup="false"`).
- Audit exported Android components (`Activity`, `Service`, `BroadcastReceiver`, `ContentProvider`), custom URL schemes, Universal Links/App Links, and WebViews (`setJavaScriptEnabled`, `setAllowFileAccess`, JS bridge exposure, CWE-749 / CWE-926).

## 2. Network, Auth & Backend Parity (MASVS-NETWORK / AUTH)
- Confirm cleartext HTTP traffic is disabled (`usesCleartextTraffic="false"`, ATS enforced) and sensitive APIs enforce TLS 1.2+/1.3 with certificate validation (and optional pinning where risk warrants).
- Verify biometric auth is backed by hardware cryptographic keys (`CryptoObject` / Keychain ACL), not a bypassable boolean UI callback.
- Confirm every mobile backend API enforces full server-side authorization, rate limiting, and anti-abuse controls independent of client-side integrity checks.
