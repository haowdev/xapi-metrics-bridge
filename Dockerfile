FROM python:3.13-alpine@sha256:2dafa4c95926379dcc636436837cce19e084c7c42cf65f141e011529febca06e

RUN addgroup -S -g 10001 exporter && adduser -S -u 10001 -G exporter -H -s /sbin/nologin exporter

WORKDIR /app

COPY requirements.txt .
RUN python3 -m pip install --no-cache-dir --require-hashes -r requirements.txt

COPY xapi_metrics_bridge.py .

# Inside a container the published port is the access control, so listen on all interfaces here.
# Running outside a container defaults to 127.0.0.1.
ENV BIND=0.0.0.0 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1

USER exporter

EXPOSE 9100/tcp

STOPSIGNAL SIGINT
ENTRYPOINT [ "python3", "/app/xapi_metrics_bridge.py" ]
