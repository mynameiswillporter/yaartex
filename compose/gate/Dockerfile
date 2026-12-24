FROM python:3.14-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables ulogd2 ulogd2-json iproute2 ca-certificates \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /opt/artex
COPY scope scope
COPY audit audit
COPY proxy proxy
COPY stream stream
COPY broker broker
ENV PYTHONPATH=/opt/artex PYTHONUNBUFFERED=1
