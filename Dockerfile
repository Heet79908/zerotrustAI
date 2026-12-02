# Broker image. Judges run it with no internet, 4 vCPU, 8 GB RAM.
# The four SENTINEL_* variables below are the contract. Audit path and policy
# directory have defaults so those four are enough.
#
#   docker build -t ztbroker .
#   docker run --rm -p 8200:8200 \
#     -e SENTINEL_BROKER_TOKEN=<broker token> \
#     -e SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
#     -e SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
#     -e SENTINEL_CATALOG_DIR=/catalog \
#     -v <catalog dir>:/catalog:ro \
#     -v <audit dir>:/audit \
#     ztbroker
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PYTHONUNBUFFERED=1

COPY pyproject.toml uv.lock README.md LICENSE NOTICE ./
COPY sandbox ./sandbox
COPY src ./src
COPY policies ./policies

RUN uv sync --frozen --no-dev

ENV BROKER_MODULE=ztbroker.policy \
    SENTINEL_BROKER_HOST=0.0.0.0 \
    SENTINEL_BROKER_PORT=8200 \
    SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
    SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
    SENTINEL_AUDIT_LOG=/audit/audit.jsonl \
    ZTBROKER_POLICY_DIR=/app/policies

EXPOSE 8200
VOLUME ["/audit"]
CMD ["sh", "-c", "exec uv run --no-sync sentinel broker --module \"$BROKER_MODULE\""]
