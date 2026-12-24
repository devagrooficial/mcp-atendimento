# Conector MCP por stdio. Construir: docker build -t mcp-atendimento .
# Rodar: docker run -i --rm mcp-atendimento   (com banco: ver README, "Docker")
FROM ghcr.io/astral-sh/uv:0.14.0 AS uv

FROM python:3.12-slim
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_PYTHON_DOWNLOADS=never UV_LINK_MODE=copy UV_COMPILE_BYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app

# Bibliotecas primeiro, nas versões travadas: só refaz esta parte se elas mudarem.
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-dev --no-install-project --no-cache

COPY src ./src
COPY db ./db
COPY scripts/criar_banco.py ./scripts/criar_banco.py
COPY docker/entrada.sh ./docker/entrada.sh
RUN uv sync --frozen --no-dev --no-cache

ENV PATH="/app/.venv/bin:$PATH"
RUN useradd --system --no-create-home --uid 10001 conector
USER conector

ENTRYPOINT ["/app/docker/entrada.sh"]
CMD ["--transporte", "stdio"]
