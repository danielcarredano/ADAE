FROM python:3.15-slim@sha256:b70a7fb3e60ceaf202ec9643be7d05cfddd334840ec58c54cda64242d743e41d
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends curl openssl util-linux ca-certificates && rm -rf /var/lib/apt/lists/*
COPY proof/requirements.txt /tmp/adae-requirements.txt
RUN python -m pip install --only-binary=:all: --require-hashes -r /tmp/adae-requirements.txt
COPY . /app
RUN python -m build --wheel --no-isolation --outdir /tmp/adae-wheel && python -m pip install --no-index --no-deps /tmp/adae-wheel/*.whl
ENV PYTHONPATH=/app/src:/app/tests ADAE_SPIRE_ARCHIVE=/opt/spire.tar.gz PYTHONDONTWRITEBYTECODE=1
