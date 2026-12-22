---
name: mobile-ios-ipa-and-masvs-audit
description: Defensive static analysis and OWASP MASVS v2.1 / MASTG audit checklist for authorized iOS IPA archives, Info.plist, Entitlements, Swift/Objective-C source, Mach-O binary hardening, Keychain, ATS, and URL schemes.
domain: appsec
category: mobile_security
standards:
  - OWASP MASVS v2.1
  - OWASP MASTG
  - CWE-312
  - CWE-295
  - CWE-939
  - CWE-522
tools:
  - python3
  - radare2
  - rabin2
  - semgrep
  - gitleaks
  - trivy
  - osv-scanner
  - yara
---

# Mobile iOS IPA, Info.plist & MASVS Security Audit

## Objective
Conduct a structured, defensive OWASP MASVS v2.1 / MASTG static audit of authorized iOS `.ipa` bundles and Swift/Objective-C source repositories on Linux/Kali.

## 1. Bundle, `Info.plist` & Entitlements Audit (`MASVS-NETWORK`, `MASVS-PLATFORM`)
1. Inspect `.ipa` (ZIP archive `Payload/*.app/`) using Python `plistlib` / `biplist`:
   - **App Transport Security (`NSAppTransportSecurity`):** flag `NSAllowsArbitraryLoads=true`, `NSAllowsArbitraryLoadsInWebContent=true`, or broad `NSExceptionAllowsInsecureHTTPLoads` (`CWE-319`, `MASTG-TEST-0065`).
   - **Custom URL Schemes (`CFBundleURLTypes`) & Universal Links (`associated-domains`):** verify strict parameter validation and absence of sensitive token leakage (`CWE-939`).
   - **Entitlements (`embedded.mobileprovision` / `.entitlements`):** flag `get-task-allow=true` in release builds, overly broad `keychain-access-groups`, or `com.apple.security.app-sandbox=false`.

## 2. Mach-O Binary Hardening (`MASVS-CODE`)
1. Inspect main Mach-O executable with `rabin2 -I` / `radare2` / `LIEF`:
   - Confirm **PIE** (`Position Independent Executable`), **Stack Canaries** (`___stack_chk_fail`), **ARC** (`_objc_release`), and stripped debug symbols.
   - Check linked frameworks and embedded strings for hardcoded API tokens, staging endpoints, or disabled TLS validation (`URLSessionDelegate` trusting invalid certificates).

## 3. Data Storage, Keychain & Privacy (`MASVS-STORAGE`, `MASVS-PRIVACY`)
1. Audit Swift/Objective-C source with `semgrep` & `gitleaks`:
   - Flag sensitive secrets/tokens stored in `UserDefaults`, unencrypted CoreData/Realm/SQLite, or `NSLog`/`print` (`CWE-312`, `CWE-532`).
   - Verify Keychain accessibility attributes (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly` vs weak `kSecAttrAccessibleAlways`).
   - Verify `NSFileProtectionComplete` on sensitive files, clipboard (`UIPasteboard`) hygiene, and background snapshot redaction.
2. Audit `WKWebView` configurations (disable legacy `UIWebView`, restrict `javaScriptEnabled` & `WKScriptMessageHandler` origin checks).

## 4. Supply Chain & iOS Dependency CVEs
1. Scan `Podfile.lock`, `Package.resolved`, and `Cartfile.resolved` using `trivy` and `osv-scanner` to identify known vulnerable Swift/CocoaPods SDKs.
