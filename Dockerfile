FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    SAP_SECURITY_ANALYZER_API_DB=/data/api-scans.db

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
      libcairo2 \
      libgdk-pixbuf-2.0-0 \
      libpango-1.0-0 \
      libpangoft2-1.0-0 \
      shared-mime-info \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --uid 10001 analyzer \
    && mkdir -p /data \
    && chown analyzer:analyzer /data

COPY . /app
RUN python -m pip install --upgrade pip \
    && python -m pip install . \
    && chown -R analyzer:analyzer /app

USER analyzer
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/', timeout=3).read(32)" || exit 1

CMD ["uvicorn", "sap_security_analyzer.web.server:app", "--host", "0.0.0.0", "--port", "8000"]
