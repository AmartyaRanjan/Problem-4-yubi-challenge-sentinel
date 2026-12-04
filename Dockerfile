# Reproducible evaluation image: pinned base + uv.lock (`uv sync --frozen` fails if the lock drifts).
FROM python:3.12.15-slim-bookworm
COPY --from=ghcr.io/astral-sh/uv:0.12.23 /uv /usr/local/bin/uv
ENV UV_LINK_MODE=copy UV_PYTHON_DOWNLOADS=never UV_PROJECT_ENVIRONMENT=/opt/venv PYTHONDONTWRITEBYTECODE=1
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends make && rm -rf /var/lib/apt/lists/*
COPY pyproject.toml uv.lock README.md ./
RUN uv sync --frozen --no-install-project
COPY src ./src
COPY tests ./tests
COPY data ./data
COPY Makefile ./
RUN uv sync --frozen
CMD ["sh", "-c", "uv run --frozen pytest && uv run --frozen python -m sentinel.eval.harness"]
