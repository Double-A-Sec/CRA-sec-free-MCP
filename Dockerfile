# CRA MCP stdio server — local Assessment via MCP.
# Build: docker compose build
# Run:   docker compose run --rm -i cra-mcp

FROM python:3.14-slim@sha256:9aaa474097d094040649f2162a627c0049b408f52138d980916788d80f04802f AS build
WORKDIR /src
COPY pyproject.toml README.md ./
COPY content ./content
COPY src ./src
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir .

FROM python:3.14-slim@sha256:9aaa474097d094040649f2162a627c0049b408f52138d980916788d80f04802f
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin cra-mcp \
    && mkdir -p /data /workspace \
    && chown cra-mcp:cra-mcp /data /workspace
COPY --from=build /usr/local /usr/local
USER 10001:10001
WORKDIR /workspace
ENV CRA_MCP_DATA_DIR=/data \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
ENTRYPOINT ["cra-mcp"]
