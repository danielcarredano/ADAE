FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34
WORKDIR /app
# Apply Debian security fixes released after the pinned base image was built.
RUN apt-get update && apt-get upgrade -y --no-install-recommends && rm -rf /var/lib/apt/lists/*
COPY proof/requirements.txt /tmp/adae-requirements.txt
RUN python -m pip install --only-binary=:all: --require-hashes -r /tmp/adae-requirements.txt
COPY . /app
RUN python -m build --wheel --no-isolation --outdir /tmp/adae-wheel && python -m pip install --no-index --no-deps /tmp/adae-wheel/*.whl
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/app/tests
