# syntax=docker/dockerfile:1
# AppSecForge-MCP API/MCP container
# WARNING: Mounting /var/run/docker.sock grants host-root-equivalent access.
# Safer alternatives: run scanners on the host and only use this container for
# the API/MCP server, or use a dedicated Docker-in-Docker (DinD) runner with
# restricted capabilities.
FROM python:3.11-slim@sha256:8c4d8b7e7f3a4e2b1c5d6e7f8a9b0c1d2e3f4a5b6c7d8e9f0a1b2c3d4e5f6a7b

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user
RUN groupadd -r appsecforge && useradd -r -g appsecforge -s /sbin/nologin appsecforge

# Copy and install Python dependencies
COPY pyproject.toml requirements.txt ./
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -e ".[dev]"

# Copy application code
COPY app/ ./app/
COPY README.md LICENSE ./

# Change ownership to non-root user
RUN chown -R appsecforge:appsecforge /app

USER appsecforge

# Expose API port
EXPOSE 8000

# Default: run MCP server over stdio
ENTRYPOINT ["python", "-m", "app.mcp_server"]
CMD ["--transport", "stdio"]
