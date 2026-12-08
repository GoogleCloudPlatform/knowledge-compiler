# Copyright 2026 Google LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

# Build from repository root:
#   docker build -f deploy/cloudrun-mcp/Dockerfile -t knowledge-compiler-mcp .
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONUTF8=1 \
    PORT=8080 \
    HOST=0.0.0.0 \
    KC_MCP_AUTH_MODE=oauth_jwt

WORKDIR /app

COPY deploy/cloudrun-mcp/requirements.txt /app/deploy/cloudrun-mcp/requirements.txt
RUN pip install --no-cache-dir -r /app/deploy/cloudrun-mcp/requirements.txt

COPY scripts/ /app/scripts/
COPY examples/starter-vault/ /app/examples/starter-vault/
COPY deploy/cloudrun-mcp/ /app/deploy/cloudrun-mcp/

RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin appuser \
    && chown -R appuser:appuser /app

USER appuser

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz', timeout=3)"

ENTRYPOINT ["python3", "/app/deploy/cloudrun-mcp/mcp_server.py"]
