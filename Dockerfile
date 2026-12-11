FROM python:3.12-slim-bookworm

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir pyyaml

COPY client/python/collect_server_info_v*.py /app/client/python/
COPY client/collector_release.json /app/client/collector_release.json
COPY client/rules/services.yaml /app/client/rules/services.yaml
COPY server /app/server

ENV PYTHONUNBUFFERED=1
EXPOSE 8088

WORKDIR /app/server
CMD ["python3", "server.py", "--host", "0.0.0.0", "--port", "8088", "--db", "/app/server/data/assets.db"]
