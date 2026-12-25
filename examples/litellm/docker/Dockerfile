# LiteLLM proxy image with the agentsec guardrail installed (docs/LITELLM.md, "Docker").
# Build from the repository root:
#
#   docker build -f examples/litellm/docker/Dockerfile -t agentsec-litellm:local .
#
# LITELLM_IMAGE must be a LiteLLM version listed as supported in docs/LITELLM.md. Pin it by
# digest. agentsec is pure Python and needs only PyYAML and jsonschema, which the LiteLLM image
# already ships, so it is installed with --no-deps: no LiteLLM dependency is replaced.
ARG LITELLM_IMAGE=ghcr.io/berriai/litellm:v1.113.7@sha256:ff3f28debaf58575d18ea8fa4a096a32e583ad821bd0063788f4de7ad61946df

FROM python:3.13-alpine@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY requirements/requirements-release-tools.txt requirements/
RUN pip install --require-hashes -r requirements/requirements-release-tools.txt
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN python -m build --no-isolation --wheel \
    && pip install --no-deps --no-compile --target /opt/agentsec dist/*.whl \
    && mkdir -p /empty


FROM ${LITELLM_IMAGE}
COPY --from=build /opt/agentsec /opt/agentsec
# The audit directory, owned by the image's non-root user so a named volume mounted here is
# writable (a new volume copies this ownership).
COPY --from=build --chown=65532:65532 /empty /var/log/agentsec
# Prepended, so the image's own PYTHONPATH (/app) still applies.
ENV PYTHONPATH=/opt/agentsec:/app
# The root filesystem is read-only, so the audit chain key made on first run lives on the audit
# volume (keys/, mode 0700) and survives restarts. For a key the log's writer cannot read, mount
# one and set AGENTSEC_AUDIT_KEY=file: or kms:.
ENV AGENTSEC_STATE_DIR=/var/log/agentsec/keys
# The base image's own non-root user, stated so the image never runs as root.
USER 65532:65532
# Fails the build if agentsec cannot be imported next to this LiteLLM.
RUN ["python", "-c", "import agentsec.integrations.litellm"]
# LiteLLM starts WITHOUT a guardrail entry it finds invalid (no `mode`, say). The preflight
# checks the --config file first and the container exits non-zero unless the agentsec entry
# will load; only then the image's own entrypoint runs, with the same arguments.
ENTRYPOINT ["/bin/sh", "-c", "python -m agentsec.integrations.litellm_preflight \"$@\" && exec /app/docker-entrypoint.sh \"$@\"", "agentsec-preflight"]
