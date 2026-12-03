FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends curl openssl util-linux ca-certificates && rm -rf /var/lib/apt/lists/*
COPY proof/constraints.txt /tmp/constraints.txt
RUN python -m pip install --disable-pip-version-check -r /tmp/constraints.txt 'grpcio==1.86.0' 'protobuf>=7.35.1,<8'
COPY . /app
RUN python -m pip install --disable-pip-version-check --no-deps .
ENV PYTHONPATH=/app/src:/app/tests ADAE_SPIRE_ARCHIVE=/opt/spire.tar.gz PYTHONDONTWRITEBYTECODE=1
