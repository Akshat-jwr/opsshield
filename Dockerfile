FROM python:3.11-slim

WORKDIR /app

COPY --from=ghcr.io/astral-sh/uv:0.7.2 /uv /usr/local/bin/uv

COPY pyproject.toml README.md ./
COPY src ./src
COPY configs ./configs

RUN uv sync --no-dev --no-cache

ENV PYTHONPATH=/app/src
ENV PATH="/app/.venv/bin:$PATH"

CMD ["uvicorn", "opsshield.gateway.app:app", "--host", "0.0.0.0", "--port", "8000"]
