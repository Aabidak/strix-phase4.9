FROM ghcr.io/usestrix/strix-sandbox:1.4.2-orig

USER root
ENV DEBIAN_FRONTEND=noninteractive

# Layer 1 (preserved for instant Docker build cache): Core Kali VAPT toolset + wordlists
RUN apt-get update && apt-get install -y --no-install-recommends \
      amass \
      assetfinder \
      findomain \
      dnsx \
      massdns \
      httprobe \
      masscan \
      rustscan \
      hakrawler \
      feroxbuster \
      gobuster \
      wfuzz \
      nikto \
      whatweb \
      wpscan \
      dalfox \
      commix \
      testssl.sh \
      sslscan \
      sslyze \
      paramspider \
      xsstrike \
      uro \
      qsreplace \
      wordlists \
      seclists \
    && rm -rf /var/lib/apt/lists/*

# Layer 2: Core Go URL/dedup pipeline utilities (cached)
RUN GOBIN=/usr/local/bin go install github.com/lc/gau/v2/cmd/gau@latest \
    && GOBIN=/usr/local/bin go install github.com/tomnomnom/waybackurls@latest \
    && GOBIN=/usr/local/bin go install github.com/tomnomnom/anew@latest \
    && GOBIN=/usr/local/bin go install github.com/tomnomnom/unfurl@latest \
    && rm -rf /root/go /root/.cache/go-build

# Layer 3: Heavy-Duty Enterprise Kali DNS, Metadata, Protocol & Service Auditing Tools
RUN apt-get update && apt-get install -y --no-install-recommends \
      dnsrecon \
      fierce \
      fd-find \
      yq \
      libimage-exiftool-perl \
      tshark \
      socat \
      netcat-openbsd \
      smbclient \
      ldap-utils \
      redis-tools \
      postgresql-client \
      default-mysql-client \
    && rm -rf /var/lib/apt/lists/*

# Layer 4: ProjectDiscovery Enterprise Perimeter Suite (tlsx, cdncheck, asnmap, mapcidr, alterx)
RUN GOBIN=/usr/local/bin go install github.com/projectdiscovery/tlsx/cmd/tlsx@latest \
    && GOBIN=/usr/local/bin go install github.com/projectdiscovery/cdncheck/cmd/cdncheck@latest \
    && GOBIN=/usr/local/bin go install github.com/projectdiscovery/asnmap/cmd/asnmap@latest \
    && GOBIN=/usr/local/bin go install github.com/projectdiscovery/mapcidr/cmd/mapcidr@latest \
    && GOBIN=/usr/local/bin go install github.com/projectdiscovery/alterx/cmd/alterx@latest \
    && rm -rf /root/go /root/.cache/go-build

# Layer 5: Python venv DNS/YAML auditing libraries + fast binary symlinks
RUN if [ -x /app/.venv/bin/pip ]; then /app/.venv/bin/pip install --no-cache-dir dnspython pyyaml; fi \
    && if [ -x /usr/bin/testssl ] && [ ! -e /usr/local/bin/testssl.sh ]; then ln -s /usr/bin/testssl /usr/local/bin/testssl.sh; fi \
    && if [ -x /usr/lib/amass/amass ]; then ln -sf /usr/lib/amass/amass /usr/local/bin/amass; fi \
    && if [ -x /usr/bin/fdfind ] && [ ! -e /usr/local/bin/fd ]; then ln -s /usr/bin/fdfind /usr/local/bin/fd; fi

# Layer 6: Pre-built Heavy-Duty Defensive Recon, Canary Baseline & Intelligence Pipeline
COPY strix-recon-pipeline /usr/local/bin/strix-recon-pipeline
RUN chmod 755 /usr/local/bin/strix-recon-pipeline

# Layer 7: Principal-Grade JS/Sourcemap Extractor & HTTP Posture / Canary Diff Inspector
COPY strix-js-intel /usr/local/bin/strix-js-intel
COPY strix-posture-audit /usr/local/bin/strix-posture-audit
RUN chmod 755 /usr/local/bin/strix-js-intel /usr/local/bin/strix-posture-audit

# Layer 8: Purple-Team Zero-Gap Coverage & Defensive API/JWT Schema Inspectors
COPY strix-gap-audit /usr/local/bin/strix-gap-audit
COPY strix-api-audit /usr/local/bin/strix-api-audit
RUN chmod 755 /usr/local/bin/strix-gap-audit /usr/local/bin/strix-api-audit

# Layer 9: Whole-Enterprise SBOM/CVE, gRPC, SSH, HTTP/2, CIS Hardening & Python SAST/SCA Suite
RUN apt-get update && apt-get install -y --no-install-recommends \
      syft \
      grype \
      ssh-audit \
      lynis \
      checksec \
      nghttp2-client \
      httpie \
      poppler-utils \
      mtr-tiny \
      ipcalc \
    && rm -rf /var/lib/apt/lists/* \
    && GOBIN=/usr/local/bin go install github.com/fullstorydev/grpcurl/cmd/grpcurl@latest \
    && rm -rf /root/go /root/.cache/go-build \
    && if [ -x /app/.venv/bin/pip ]; then /app/.venv/bin/pip install --no-cache-dir bandit pip-audit; fi

# Layer 10: Elite Bug Bounty Recon, JS/API Intelligence & OSV-Scanner Suite (audited MIT/Apache-2.0/BSD-3-Clause)
RUN GOBIN=/usr/local/bin go install github.com/projectdiscovery/chaos-client/cmd/chaos@latest \
    && GOBIN=/usr/local/bin go install github.com/projectdiscovery/uncover/cmd/uncover@latest \
    && GOBIN=/usr/local/bin go install github.com/BishopFox/jsluice/cmd/jsluice@latest \
    && GOBIN=/usr/local/bin go install github.com/denandz/sourcemapper@latest \
    && GOBIN=/usr/local/bin go install github.com/003random/getJS/v2@latest \
    && GOBIN=/usr/local/bin go install github.com/tomnomnom/gf@latest \
    && GOBIN=/usr/local/bin go install github.com/google/osv-scanner/v2/cmd/osv-scanner@latest \
    && rm -rf /root/go /root/.cache/go-build \
    && if [ -x /app/.venv/bin/pip ]; then \
         /app/.venv/bin/pip install --no-cache-dir xnlinkfinder && \
         if [ -x /app/.venv/bin/xnLinkFinder ]; then ln -sf /app/.venv/bin/xnLinkFinder /usr/local/bin/xnLinkFinder; fi; \
       fi

COPY strix-bb-js-intel /usr/local/bin/strix-bb-js-intel
RUN chmod 755 /usr/local/bin/strix-bb-js-intel

USER pentester
