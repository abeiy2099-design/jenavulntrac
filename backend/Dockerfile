# syntax=docker/dockerfile:1
# One image for the API, the worker and the `jvt` CLI. Every downloaded binary is pinned by version AND
# SHA-256, so a re-tagged or tampered release fails the build (lesson of the March 2026 Trivy compromise).
# Build context: repository root.

FROM python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3 AS tools
ARG TRIVY_VERSION=0.76.2
ARG TRIVY_SHA256=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ARG OSV_VERSION=2.7.1
ARG OSV_SHA256=fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8
ARG OPENGREP_VERSION=1.33.1
ARG OPENGREP_SHA256=46e8133cc490f9f50518061590ce2f6be5a08afaeda034471c0ceda4b3899808
ARG OPENGREP_RULES_SHA=f1d2b562b414783763fd02a6ed2736eaed622efa
ARG BUNDLE_COMMUNITY_RULES=true
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates git \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /dl
RUN set -eux; mkdir -p /out/bin; \
    curl -fsSLo trivy.tgz "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz"; \
    echo "${TRIVY_SHA256}  trivy.tgz" | sha256sum -c -; tar -xzf trivy.tgz trivy; mv trivy /out/bin/; \
    curl -fsSLo gitleaks.tgz "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"; \
    echo "${GITLEAKS_SHA256}  gitleaks.tgz" | sha256sum -c -; tar -xzf gitleaks.tgz gitleaks; mv gitleaks /out/bin/; \
    curl -fsSLo /out/bin/osv-scanner "https://github.com/google/osv-scanner/releases/download/v${OSV_VERSION}/osv-scanner_linux_amd64"; \
    echo "${OSV_SHA256}  /out/bin/osv-scanner" | sha256sum -c -; \
    curl -fsSLo /out/bin/opengrep "https://github.com/opengrep/opengrep/releases/download/v${OPENGREP_VERSION}/opengrep_manylinux_x86"; \
    echo "${OPENGREP_SHA256}  /out/bin/opengrep" | sha256sum -c -; \
    chmod 0755 /out/bin/*
COPY rules /out/rules
RUN set -eux; if [ "$BUNDLE_COMMUNITY_RULES" = "true" ]; then \
      git init -q /dl/og && git -C /dl/og fetch -q --depth 1 https://github.com/opengrep/opengrep-rules "${OPENGREP_RULES_SHA}" \
      && git -C /dl/og checkout -q FETCH_HEAD && mkdir -p /out/rules/opengrep-rules && cp /dl/og/LICENSE /out/rules/opengrep-rules/ \
      && for lang in python javascript typescript go java php ruby csharp; do \
           (cd /dl/og && find "$lang" -path '*security*' -name '*.yaml' ! -name '*.test.yaml' ! -name '*.fixed.*' \
             -exec cp --parents {} /out/rules/opengrep-rules/ \;) ; \
         done; \
    fi; find /out/rules -name '*.yaml' | wc -l

FROM python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1 \
    JVT_RULES_DIR=/opt/jvt/rules JVT_EXAMPLES_DIR=/opt/jvt/examples/vulnerable-app JVT_ENGINE_HOME=/tmp
RUN apt-get update && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --uid 10001 --create-home --shell /usr/sbin/nologin jvt \
    && mkdir -p /work /data /cache/trivy && chown -R jvt:jvt /work /data /cache
COPY --from=tools /out/bin/ /usr/local/bin/
COPY --from=tools /out/rules /opt/jvt/rules
WORKDIR /app
COPY backend/requirements.lock ./
RUN pip install -r requirements.lock
COPY backend/ ./
RUN pip install --no-deps . && rm -rf build *.egg-info
COPY examples/vulnerable-app /opt/jvt/examples/vulnerable-app
USER 10001
EXPOSE 8000
CMD ["sh", "-c", "alembic upgrade head && exec uvicorn jenavulntrac.main:app --host 0.0.0.0 --port 8000 --proxy-headers --forwarded-allow-ips='*' --workers 2"]
