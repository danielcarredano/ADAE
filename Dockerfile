FROM python:3.15-slim-bookworm@sha256:703fe652e2a2e47adbeaad9e7513221004a80f013c7c2e01a5ddccf2854c43cc

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    HOST=0.0.0.0 \
    PORT=8080

WORKDIR /app

COPY requirements/host.txt /tmp/adae-requirements.txt
RUN python -m pip install --only-binary=:all: --require-hashes -r /tmp/adae-requirements.txt
COPY . /app

RUN python -m build --wheel --no-isolation --outdir /tmp/adae-wheel && python -m pip install --no-index --no-deps /tmp/adae-wheel/*.whl \
    && groupadd --system --gid 10001 adae \
    && useradd --system --uid 10001 --gid adae --home-dir /nonexistent --shell /usr/sbin/nologin adae

USER 10001:10001

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=45s --retries=3 \
    CMD ["python", "-m", "ada_ledger.healthcheck"]

CMD ["adae-host"]
