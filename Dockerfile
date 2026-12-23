FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CACHESURGEON_DATA_DIR=/data \
    CACHESURGEON_HOST=0.0.0.0

RUN useradd --create-home --uid 10001 cachesurgeon && \
    mkdir -p /app /data && \
    chown -R cachesurgeon:cachesurgeon /app /data

WORKDIR /app
COPY pyproject.toml README.md ./
COPY cachesurgeon ./cachesurgeon

RUN pip install --no-cache-dir --upgrade pip setuptools && \
    pip install --no-cache-dir .

USER cachesurgeon

EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import os, urllib.request; p = os.environ.get('CACHESURGEON_PORT') or os.environ.get('PORT') or '8787'; urllib.request.urlopen(f'http://127.0.0.1:{p}/api/health', timeout=3)" || exit 1

CMD ["cachesurgeon", "start"]
