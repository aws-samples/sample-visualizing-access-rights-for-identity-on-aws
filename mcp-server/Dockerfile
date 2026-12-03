# ARM64 image for hosting the ARIA-gv MCP server on Amazon Bedrock AgentCore
# Runtime. AgentCore requires an ARM64 container that serves the MCP protocol
# over streamable-HTTP on 0.0.0.0:8000 at /mcp. build-and-push.sh sets the
# platform (docker build --platform linux/arm64).
#
# The base image is pinned by the digest of its multi-arch index, so a re-pushed
# tag cannot change the build. The tag is kept so readers can see the version. To move
# to a newer image, replace both with the new tag and the Docker-Content-Digest of
# registry-1.docker.io/v2/library/python/manifests/<tag>. Keep it in step with
# aida-addon/agentcore-identity-mcp-server/Dockerfile.
FROM python:3.12.15-slim-trixie@sha256:a0f57064cbdcd6285fa45f51237ab0b35ea8ebaed06a1f5973e89e19dfb86704

# Do not buffer stdout/stderr so logs reach CloudWatch promptly.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# Install the package. Copy metadata first for better layer caching.
COPY pyproject.toml README.md ./
COPY aria_mcp_server ./aria_mcp_server
RUN pip install --no-cache-dir .

# Run as a non-root user.
RUN useradd --create-home --uid 10001 appuser
USER appuser

EXPOSE 8000

# Liveness check: confirm the streamable-HTTP server is listening on 8000.
# Uses a TCP connect via the in-image Python (no curl in slim images), and works
# as the non-root user. Note: AgentCore Runtime manages health at the MCP
# protocol layer and does not consume this; it applies when the image runs under
# Docker/ECS and satisfies container security scanners.
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["python", "-c", "import socket; s=socket.socket(); s.settimeout(3); s.connect(('127.0.0.1', 8000)); s.close()"]

# Streamable-HTTP entrypoint (0.0.0.0:8000, path /mcp, stateless).
CMD ["aria-gv-mcp-http"]
