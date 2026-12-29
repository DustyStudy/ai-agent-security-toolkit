# The agentsec gateway (`agentsec serve`). Build from the repository root:
#
#   docker build -t agentsec-gateway .
#
# Mount a config directory at /etc/agentsec and a writable volume at /var/lib/agentsec
# (audit log, bundle state). With more than one replica, set AGENTSEC_REPLICA_ID per container.
# See docs/GATEWAY.md, "Container image".

# Pinned by digest; Dependabot moves it (.github/dependabot.yml).
FROM python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e AS build

ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src

# Dependencies first, from the hash-pinned locks, so this layer is reused until a lock changes.
# The runtime venv has no pip of its own: the build stage's pip installs into it.
COPY requirements/requirements-gateway.txt requirements/requirements-release-tools.txt requirements/
RUN python -m venv --without-pip /opt/agentsec \
    && pip --python /opt/agentsec/bin/python install --require-hashes -r requirements/requirements-gateway.txt \
    && pip install --require-hashes -r requirements/requirements-release-tools.txt

# The wheel is built as the release builds it: backend from the hashed lock, no isolation.
# setup.py keeps the agentsec-scan and agentsec-litellm modules out of it.
COPY pyproject.toml setup.py README.md LICENSE ./
COPY src ./src
RUN python -m build --no-isolation --wheel \
    && pip --python /opt/agentsec/bin/python install --no-deps dist/*.whl


FROM python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e

# A fixed numeric id, so `runAsNonRoot` and volume ownership can name it.
# The base image's own pip goes too: nothing is installed at runtime.
# apk upgrade takes Alpine security fixes the pinned base has not been rebuilt with yet
# (0.16.0: busybox and openssl HIGHs blocked publication).
RUN apk upgrade --no-cache \
    && python -m pip uninstall --yes --quiet pip \
    && addgroup -S -g 10001 agentsec \
    && adduser -S -D -H -u 10001 -G agentsec -s /sbin/nologin agentsec \
    && mkdir -p /var/lib/agentsec \
    && chown 10001:10001 /var/lib/agentsec \
    && chmod 0700 /var/lib/agentsec

COPY --from=build /opt/agentsec /opt/agentsec

# AGENTSEC_STATE_DIR: the user has no home and the root filesystem is read-only, so the audit
# chain key made on first run lives on the data volume (keys/, mode 0700) and survives restarts.
# For a key the log's writer cannot read, mount one and set AGENTSEC_AUDIT_KEY=file: or kms:.
ENV PATH=/opt/agentsec/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    AGENTSEC_STATE_DIR=/var/lib/agentsec/keys

USER 10001:10001
WORKDIR /etc/agentsec
EXPOSE 8443

# Probe /healthz from the orchestrator using the port and TLS settings in the mounted config.
ENTRYPOINT ["agentsec"]
CMD ["serve", "--config", "/etc/agentsec/gateway.yaml"]
