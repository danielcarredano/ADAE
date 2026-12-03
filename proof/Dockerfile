FROM python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34
WORKDIR /app
COPY proof/constraints.txt /tmp/constraints.txt
RUN python -m pip install --disable-pip-version-check -r /tmp/constraints.txt
COPY . .
RUN python -m pip install --disable-pip-version-check --no-deps .
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=/app/tests
