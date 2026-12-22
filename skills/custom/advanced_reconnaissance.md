---
name: advanced_reconnaissance
description: Automated discovery, asset enumeration, port scanning, URL crawling, and parameter fuzzing workflow
---

# Advanced Reconnaissance Workflow

Comprehensive reconnaissance surfaces hidden attack vectors before targeting business logic.

## 1. Passive & Active Subdomain Enumeration
```bash
subfinder -d target.com -all -silent | httpx -silent -status-code -title -tech-detect -o live_subs.txt
```

## 2. Fast Port Scanning
```bash
naabu -list live_subs.txt -top-ports 1000 -silent -rate 1000 -o open_ports.txt
```

## 3. Web Crawling & Endpoint Discovery
```bash
katana -list live_subs.txt -d 3 -jc -silent -o endpoints.txt
```
Filter for endpoints containing parameters (`?`, `&`) or API routes (`/api/`, `/v1/`, `/v2/`).

## 4. Directory & Route Fuzzing
```bash
ffuf -u https://target.com/FUZZ -w /usr/share/seclists/Discovery/Web-Content/common.txt -mc 200,301,302,401,403 -c
```

## 5. JavaScript Endpoint & Secret Extraction
Extract bundled JS scripts and grep for endpoints, API keys, and sensitive comments:
```bash
curl -s https://target.com/ | grep -Eo '(https?://[^"'\'' ]+|/[^"'\'' ]+\.js)' | while read url; do
    curl -sk "$url" | grep -Eo '("[^"]{32,}"|API_KEY|Bearer|token|secret)'
done
```
