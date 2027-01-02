FROM python:3.11-slim@sha256:460ebf263e489b10d56154d7e3f4380623a3dbbb28c1c71d49a0a9766864801d
WORKDIR /app
# Apply Debian security fixes released after the pinned base image was built.
RUN apt-get update && apt-get upgrade -y --no-install-recommends && apt-get install -y --no-install-recommends curl openssl util-linux ca-certificates && rm -rf /var/lib/apt/lists/*
COPY proof/requirements.txt /tmp/adae-requirements.txt
RUN python -m pip install --only-binary=:all: --require-hashes -r /tmp/adae-requirements.txt
COPY examples/agent_sdks/walkthrough.lock /tmp/adae-sdk.lock
RUN python -m pip install --only-binary=:all: --no-deps --require-hashes -r /tmp/adae-sdk.lock && python -m pip check
COPY . /app
RUN python -m build --wheel --no-isolation --outdir /tmp/adae-wheel && python -m pip install --no-index --no-deps /tmp/adae-wheel/*.whl
ENV PYTHONPATH=/app/src:/app/tests ADAE_SPIRE_ARCHIVE=/opt/spire.tar.gz PYTHONDONTWRITEBYTECODE=1
