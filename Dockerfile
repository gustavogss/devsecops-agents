FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1

RUN groupadd --system app && useradd --system --gid app --home /app app
WORKDIR /app

COPY pyproject.toml README.md ./
COPY core ./core
COPY agents ./agents
COPY integrations ./integrations
COPY adapters ./adapters
COPY providers ./providers
COPY policies ./policies
COPY rules ./rules
COPY examples ./examples

RUN pip install --no-cache-dir . && chown -R app:app /app
USER app

HEALTHCHECK --interval=30s --timeout=5s --retries=3   CMD devsecops-agents agents > /dev/null || exit 1

ENTRYPOINT ["devsecops-agents"]
CMD ["--help"]
