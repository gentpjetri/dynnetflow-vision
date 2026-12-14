FROM golang:1.25-alpine AS collector
RUN CGO_ENABLED=0 GOBIN=/out go install github.com/netsampler/goflow2/v2/cmd/goflow2@v2.2.6
FROM python:3.13-slim
LABEL org.opencontainers.image.title="DynNetFlow Vision" org.opencontainers.image.version="0.4.0" org.opencontainers.image.licenses="MIT"
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 DATA_DIR=/data
WORKDIR /app
COPY --from=collector /out/goflow2 /usr/local/bin/goflow2
COPY --from=collector /go/pkg/mod/github.com/netsampler/goflow2/v2@v2.2.6/LICENSE /usr/share/doc/goflow2/LICENSE
RUN apt-get update && apt-get install -y --no-install-recommends snmp && rm -rf /var/lib/apt/lists/*
COPY app.py discovery.py rest_discovery.py topology.py zones.py security_events.py /app/
COPY LICENSE /usr/share/doc/dynnetflow-vision/LICENSE
COPY .env.example config/discovery.example.json config/zones.example.json config/rest-devices.example.json /usr/share/doc/dynnetflow-vision/examples/
COPY web/index.html web/app.js web/topology.js web/style.css /app/web/
RUN groupadd -g 10001 vision && useradd -u 10001 -g vision -M -s /usr/sbin/nologin vision && mkdir /data && chown 10001:10001 /data
USER 10001:10001
EXPOSE 8080/tcp 2055/udp 5514/udp
CMD ["python", "app.py"]
