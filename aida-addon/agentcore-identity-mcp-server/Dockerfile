# ARM64 image for hosting the AgentCore-aware ARIA-gv MCP server (ARIA-gv tools
# plus Amazon Bedrock AgentCore agent identity tools) on Amazon Bedrock AgentCore
# Runtime. AgentCore requires an ARM64 container that serves the MCP protocol
# over streamable-HTTP on 0.0.0.0:8000 at /mcp. build-and-push.sh sets the
# platform (docker build --platform linux/arm64).
#
# The base image is pinned by the digest of its multi-arch index, so a re-pushed
# tag cannot change the build. The tag is kept so readers can see the version. To move
# to a newer image, replace both with the new tag and the Docker-Content-Digest of
# registry-1.docker.io/v2/library/python/manifests/<tag>.
FROM python:3.12.15-slim-trixie@sha256:a0f57064cbdcd6285fa45f51237ab0b35ea8ebaed06a1f5973e89e19dfb86704

# Do not buffer stdout/stderr so logs reach CloudWatch promptly.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install the hash-locked dependencies first (requirements.txt, generated from
# pyproject.toml with uv pip compile --generate-hashes), then the package itself
# with --no-deps so pip resolves nothing on its own.
COPY requirements.txt ./
RUN pip install --no-cache-dir --require-hashes -r requirements.txt
COPY pyproject.toml README.md ./
COPY agentcore_aria_mcp_server ./agentcore_aria_mcp_server
RUN pip install --no-cache-dir --no-deps .

# Run as a non-root user.
RUN useradd --create-home --uid 10001 appuser
USER appuser

EXPOSE 8000

# Liveness check: confirm the streamable-HTTP server is listening on 8000.
# It opens a TCP connection with the image's own Python (slim images have no curl), and works
# as the non-root user. AgentCore Runtime checks health at the MCP protocol level and ignores
# this. It is used when the image runs under Docker or ECS, and it keeps container security
# scanners happy.
# Exec form, no shell: a refused or timed-out connection raises, and python exits 1 (unhealthy).
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import socket; s=socket.socket(); s.settimeout(3); s.connect(('127.0.0.1', 8000)); s.close()"]

# Streamable-HTTP entrypoint (0.0.0.0:8000, path /mcp, stateless).
CMD ["agentcore-aria-gv-mcp-http"]
