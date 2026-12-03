FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34
WORKDIR /app
COPY . .
RUN python -m pip install --disable-pip-version-check ".[test]" hypothesis==6.151.9
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/app/tests
