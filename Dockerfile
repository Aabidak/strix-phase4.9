# ==============================================================================
# STRIX CTF v1.0.0 — Optional Portable Non-Root Container Build (UID 10001)
# ==============================================================================
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    STRIX_CTF_HOME=/opt/strix-ctf \
    STRIX_HOME=/opt/strix-ctf \
    STRIX_CTF_ROUTER_PORT=9192 \
    STRIX_CTF_DASHBOARD_PORT=9195 \
    STRIX_CTF_BRAIN_PORT=9196 \
    PATH="/opt/strix-ctf/bin:${PATH}"

RUN apt-get update && apt-get install -y --no-install-recommends \
      bash \
      curl \
      file \
      binutils \
      sqlite3 \
      openssl \
      jq \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 strixctf \
    && useradd --uid 10001 --gid 10001 --create-home --shell /bin/bash strixctf

WORKDIR /opt/strix-ctf

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY --chown=strixctf:strixctf . /opt/strix-ctf/

RUN mkdir -p /opt/strix-ctf/logs /opt/strix-ctf/ctf_projects /opt/strix-ctf/data /opt/strix-ctf/config \
    && chown -R strixctf:strixctf /opt/strix-ctf \
    && chmod +x /opt/strix-ctf/bin/strix /opt/strix-ctf/bin/strix-ctf \
       /opt/strix-ctf/install.sh /opt/strix-ctf/start_strix_ctf.sh /opt/strix-ctf/stop_strix_ctf.sh \
       /opt/strix-ctf/start_strix.sh /opt/strix-ctf/stop_strix.sh /opt/strix-ctf/verify_install.sh

USER 10001:10001

EXPOSE 9192 9195 9196

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python3 /opt/strix-ctf/strix_app.py --version >/dev/null || exit 1

ENTRYPOINT ["python3", "/opt/strix-ctf/strix_app.py"]
CMD ["status", "--json"]
